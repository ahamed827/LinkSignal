# Third-party data and model provenance

LinkSignal uses published data for anti-phishing research and evaluation. Source licenses and terms apply to the respective material. The repository contains aggregate results, dataset citations, and scripts. Raw URL data, prepared datasets, and per-record research outputs are kept locally.

| Source | Role and terms |
|---|---|
| [PhreshPhish dataset](https://huggingface.co/datasets/phreshphish/phreshphish) and [paper](https://arxiv.org/abs/2507.10854) | Documented V2.0 training source and part of the V3.0 and V4.0 development data. The dataset uses [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The publisher clarified its [anti-phishing use terms](https://huggingface.co/datasets/phreshphish/phreshphish/discussions/14). LinkSignal models are derived from training on published data. |
| [Yadav et al., Phishing and Legitimate Websites Dataset](https://doi.org/10.5281/zenodo.23477065) | CC BY 4.0 archive used in V2.0 evaluation and V3.0 and V4.0 development. It cites [PhishTank](https://phishtank.org/terms.php) and [Tranco](https://tranco-list.eu/). |
| [Hannousse and Yahiouche, Web page phishing detection](https://doi.org/10.17632/c2gw7fy2j4.3) | CC BY 4.0 historical benchmark used in V3.0 evaluation and V4.0 development and stress testing. The [associated paper](https://arxiv.org/html/2010.12847#S4.SS1) identifies PhishTank and OpenPhish as its phishing sources. |
| [Ramadhan and Adijono, Forensic triage of phishing URLs](https://doi.org/10.5281/zenodo.24246699) and [MELEF archive](https://github.com/PromptForge/melef-paper-Open-Datasets-Cybersecurity/tree/453755866c4777f6b13623a54fc1eb2cc6dce579) | Phase 5 generalization analysis and V4.0 development. The Zenodo record retains upstream feed terms for third-party URL lists. The training inputs include archived OpenPhish URL records. |
| [OpenPhish](https://www.openphish.com/terms.html), [Common Crawl](https://commoncrawl.org/terms-of-use), and [Tranco list 8P8NV](https://tranco-list.eu/list/8P8NV) | Sources for dated V4.0 validation and test records. LinkSignal publishes aggregate outcomes with provenance. |

## Saved models

- **V2.0** ships as the unchanged baseline. Its documented source is the published PhreshPhish dataset. The exact V2.0 training manifest is unavailable.
- **V3.0** is kept local while redistribution clearance is checked for an artifact trained in part on PhishTank-derived records from the Zenodo release.
- **V4.0** is kept local because the published terms leave redistribution clearance for the trained artifact unresolved.

Use only trusted copies of the expected Joblib artifacts. The [setup guide](README.md#run-locally) gives the paths and V4.0 checksum.

## V4.0 redistribution review

The frozen V4.0 split records 93,135 fitting rows from five corpora. Two have directly traceable OpenPhish inputs. The Ramadhan–Adijono dataset contributed 13,685 OpenPhish phishing rows and the MELEF snapshot contributed 245. The historical Hannousse dataset contributed 3,934 phishing rows drawn from a mixture of PhishTank and OpenPhish. The split audit gives counts by corpus for that mixture. A further 1,198 OpenPhish phishing rows were used in November validation to select the model and cutoff. December data were held out from fitting and selection. [Frozen split audit](v4/prepared/split_lock.json) · [Model selection](v4/results/selection.json)

The OpenPhish Community Feed links to terms that require written permission for distribution or creation of derivative works from its service data. The Ramadhan–Adijono archive uses CC BY 4.0 for its release and expressly preserves the terms of its upstream URL feeds. The pinned MELEF snapshot provides the raw feed records publicly and has no separate license file granting rights to that snapshot. [OpenPhish Community Feed](https://github.com/openphish/public_feed) · [OpenPhish terms](https://www.openphish.com/terms.html) · [Zenodo release terms](https://zenodo.org/records/24246699) · [MELEF snapshot](https://github.com/PromptForge/melef-paper-Open-Datasets-Cybersecurity/tree/453755866c4777f6b13623a54fc1eb2cc6dce579)

The published terms do not specifically address the public release of these fitted LightGBM weights. The project has no documented permission for that release. The V4.0 artifact stays excluded pending written clearance covering the fitted model and applicable upstream sources.
