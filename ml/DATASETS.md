# Datasets, sources and licences

All data is free and downloadable without an account. Raw files live in `ml/data/raw/` (git-ignored, not redistributed).
Licences below are what each dataset card / source page states; I did not audit the upstream licences further.

| Dataset | Used for | Source | Licence / terms | Size (raw -> after cleaning) |
|---|---|---|---|---|
| Phishing Email corpus (`Phishing_Email.csv`) | Email classifier: training, CV, held-out test | Hugging Face `zefang-liu/phishing-email-dataset`, a copy of the Kaggle "Phishing Email Detection" dataset by *Cyber Cop* (`subhajournal`) | LGPL-3.0 (stated on the dataset card) | 18,650 -> 17,497 unique emails (nulls, duplicates, conflicting labels removed) |
| Phishing URL corpus (`urls.json`) | URL classifier: training, CV, held-out test | Hugging Face `ealvaradob/phishing-dataset` (compiled from the Kaggle "Phishing and Legitimate URLs" set, JPCERT lists and others, per its card) | Apache-2.0 (dataset card) | 835,697 -> 731,184 URLs after cleaning and bare-domain balancing |
| SpamAssassin public corpus: `20030228_hard_ham`, `20030228_spam_2` | **External** email test only (never trained on) | Apache SpamAssassin project, https://spamassassin.apache.org/old/publiccorpus/ | Published by the project as a public corpus for filter testing; check the page for current terms | 250 legitimate ("hard ham") + 1,395 spam messages |
| OpenPhish community feed (live copy in `feed_cache`) | **External** URL test only (phishing recall) | https://openphish.com/ (public GitHub mirror) | Non-commercial use only | 299 URLs at training time |
| Official brand homepages | **External** URL test only (false-positive rate) | `analysis/brands.json` (curated by this project) | own work | 188 URLs |
| `ml/data/synthetic_india.csv` | **External** email test only | Hand-written for this project: 24 Indian-style scams and 24 legitimate messages | own work, clearly synthetic | 48 messages |

Not used: the original Kaggle files (a Kaggle login is required), and the Enron corpus directly.

## Known weaknesses of the data (also in `REPORT.md`)
* The public email corpus has no Indian transactional mail (bank statements, OTPs, bills), so the text model over-flags it.
* The legitimate emails in the corpus are mostly Enron-era business mail, while phishing mail comes from other sources. A model can
  partly learn "style and era" instead of "phishing". That is why we test on SpamAssassin and the synthetic Indian set.
* In the URL corpus, bare-domain URLs were 80% phishing, which taught a first model that "short domain = phishing"; see `REPORT.md` for how this was found and corrected.
