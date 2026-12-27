"""FastAPI service for the frozen V4.0 URL-text classifier."""

from contextlib import asynccontextmanager
import csv
from dataclasses import dataclass, field
from hashlib import file_digest
import logging
from math import isclose
from pathlib import Path
from threading import Lock
from typing import Any

import joblib
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictStr
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Receive, Scope, Send

from v4.predict import DEFAULT_V4_ARTIFACT, V4Predictor


STATIC = Path(__file__).with_name("static")
COMPARISON = DEFAULT_V4_ARTIFACT.parent.parent / "results" / "comparison.csv"
MODEL_HASH = "711b92a41aaabd19112ebc72789fc41b49f42b562e4e2c1da0fcc1a53e04cdc2"
MODEL_VERSION = "4.0"
MAX_BATCH = 100
MAX_URL_LENGTH = 4096
MAX_BODY_BYTES = 2_000_000
PREDICTION_ROUTES = {"/api/predict", "/api/predict/batch"}
LOGGER = logging.getLogger(__name__)


class SingleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: StrictStr


class BatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    urls: list[Any] = Field(min_length=1, max_length=MAX_BATCH)


class Prediction(BaseModel):
    url: str | None
    model_version: str
    predicted_label: str | None = None
    phishing_score: float | None = None
    validation_errors: list[str] = Field(default_factory=list)


class BatchResponse(BaseModel):
    model_version: str
    results: list[Prediction]


class ModelMetrics(BaseModel):
    sample_count: int
    phishing_prevalence: float
    accuracy: float
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    roc_auc: float
    pr_auc: float


class ModelInfo(BaseModel):
    model_version: str
    model_name: str
    threshold: float
    benchmark: str
    metrics: ModelMetrics
    max_batch_size: int
    max_url_length: int


@dataclass
class LocalClassifier:
    predictor: V4Predictor
    info: ModelInfo
    lock: Lock = field(default_factory=Lock)

    def analyze(self, urls: list[Any]) -> list[Prediction]:
        results = []
        positions = []
        eligible = []
        for position, url in enumerate(urls):
            record = Prediction(url=None, model_version=self.info.model_version)
            if not isinstance(url, str):
                record.validation_errors = ["URL must be a string."]
            elif len(url) > MAX_URL_LENGTH:
                record.validation_errors = [f"URL must be at most {MAX_URL_LENGTH:,} characters."]
            else:
                try:
                    url.encode("utf-8")
                except UnicodeEncodeError:
                    record.validation_errors = ["URL contains an invalid character."]
                else:
                    record.url = url
                    eligible.append(url)
                    positions.append(position)
            results.append(record)

        if eligible:
            with self.lock:
                rows = self.predictor.predict_batch(eligible)
            for position, row in zip(positions, rows, strict=True):
                result = results[position]
                result.validation_errors = list(row.validation_errors)
                result.predicted_label = row.predicted_label
                if row.class_scores is not None:
                    result.phishing_score = row.class_scores["Phishing"]
        return results


def load_classifier() -> LocalClassifier:
    with DEFAULT_V4_ARTIFACT.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != MODEL_HASH:
            raise RuntimeError("The saved V4.0 model checksum does not match.")
        stream.seek(0)
        bundle = joblib.load(stream)
    if bundle["model_version"] != MODEL_VERSION or bundle["candidate"] != "weighted_lexical_lightgbm":
        raise RuntimeError("The application requires the frozen V4.0 LightGBM artifact.")
    predictor = V4Predictor(bundle)
    with COMPARISON.open(encoding="utf-8", newline="") as stream:
        metrics, = [
            row for row in csv.DictReader(stream)
            if row["dataset"] == "test" and row["setting"] == "v4_selected"
        ]
    if not isclose(float(metrics["threshold"]), predictor.threshold, rel_tol=0, abs_tol=1e-12):
        raise RuntimeError("The benchmark cutoff does not match the loaded model.")

    return LocalClassifier(predictor, ModelInfo(
        model_version=bundle["model_version"],
        model_name="Weighted LightGBM",
        threshold=predictor.threshold,
        benchmark="December 2026 external test",
        metrics=ModelMetrics(
            sample_count=int(metrics["n"]),
            phishing_prevalence=float(metrics["phishing_prevalence"]),
            accuracy=float(metrics["accuracy"]),
            precision=float(metrics["precision"]),
            recall=float(metrics["recall"]),
            f1=float(metrics["f1"]),
            false_positive_rate=float(metrics["fpr"]),
            roc_auc=float(metrics["roc_auc"]),
            pr_auc=float(metrics["pr_auc"]),
        ),
        max_batch_size=MAX_BATCH,
        max_url_length=MAX_URL_LENGTH,
    ))


@asynccontextmanager
async def lifespan(application: FastAPI):
    application.state.classifier = load_classifier()
    yield


class LocalHTTPPolicy:
    """Keep analysis bodies bounded and page resources on this origin."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = (
                    "default-src 'none'; script-src 'self'; style-src 'self'; "
                    "img-src 'self'; connect-src 'self'; base-uri 'none'; "
                    "form-action 'self'; frame-ancestors 'none'"
                )
                headers["Referrer-Policy"] = "no-referrer"
                headers["X-Content-Type-Options"] = "nosniff"
                if scope["path"].startswith("/api/"):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        if scope["method"] == "POST" and scope["path"] in PREDICTION_ROUTES:
            error = JSONResponse({"detail": "The analysis request is too large."}, status_code=413)
            length = Headers(scope=scope).get("content-length", "")
            if length.isdecimal() and (len(length) > 10 or int(length) > MAX_BODY_BYTES):
                return await error(scope, receive, send_headers)
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    return await error(scope, receive, send_headers)
                body.extend(chunk)
                if not message.get("more_body", False):
                    break

            async def replay_body():
                nonlocal body
                if body is None:
                    return await receive()
                payload, body = bytes(body), None
                return {"type": "http.request", "body": payload, "more_body": False}

            return await self.app(scope, replay_body, send_headers)

        await self.app(scope, receive, send_headers)


app = FastAPI(title="LinkSignal API", version=MODEL_VERSION, lifespan=lifespan,
              docs_url=None, redoc_url=None)
app.add_middleware(LocalHTTPPolicy)
app.mount("/assets", StaticFiles(directory=STATIC), name="assets")


@app.exception_handler(RequestValidationError)
async def invalid_payload(request: Request, exc: RequestValidationError):
    if any(error["type"] == "json_invalid" for error in exc.errors()):
        detail = "Send a valid JSON request."
    elif request.url.path == "/api/predict/batch":
        detail = f"Send a 'urls' array with 1 to {MAX_BATCH} entries."
    else:
        detail = "Send a 'url' field containing a string."
    return JSONResponse({"detail": detail}, status_code=422)


def analyze(request: Request, urls: list[Any]) -> list[Prediction]:
    try:
        return request.app.state.classifier.analyze(urls)
    except Exception as error:
        LOGGER.error("Local model inference failed (%s).", type(error).__name__)
        raise HTTPException(status_code=500, detail="Analysis failed. Please try again.") from None


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health(request: Request):
    return {"status": "ready", "model_version": request.app.state.classifier.info.model_version}


@app.get("/api/model", response_model=ModelInfo)
def model_info(request: Request):
    return request.app.state.classifier.info


@app.post("/api/predict", response_model=Prediction, responses={
    422: {"description": "Invalid request or URL."},
})
def predict(payload: SingleRequest, request: Request):
    result, = analyze(request, [payload.url])
    if result.validation_errors:
        return JSONResponse(result.model_dump(), status_code=422)
    return result


@app.post("/api/predict/batch", response_model=BatchResponse)
def predict_batch(payload: BatchRequest, request: Request):
    return BatchResponse(model_version=request.app.state.classifier.info.model_version,
                         results=analyze(request, payload.urls))
