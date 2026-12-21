# PhishGuard AI

[Open the live scanner](https://phishguard-ai-argaof9kdvyxmvnwudyndg.streamlit.app/) · [Evaluation report](PROJECT_REPORT.md) · [Combined benchmark](combined_metrics.json)

Streamlit URL review for an Information Security course. The app checks the actual hostname, displays three model estimates and explains the address evidence behind each decision. Single URL scans automatically request eligible public HTTPS pages. Disable all three online checks before submitting private addresses.

## Run

Use Python 3.12 in a virtual environment. The entry point is app.py.

    python -m pip install -r requirements.txt
    python -m streamlit run app.py

For regression tests run the following from the repository root.

    python -m pip install pytest qrcode
    python -m pytest -q

Try a LinkedIn profile, a university portal and a misleading address in Bulk mode. The examples below are test inputs. The final example should trigger a warning.

    https://www.linkedin.com/in/sample-student
    https://enrollment.aiou.edu.pk/
    https://linkedin.com.example.org/

## What the result means

The hostname models ignore page paths, tracking parameters and profile IDs. Separate rules inspect user information before @, brand spelling, redirects embedded in query values, HTTP, ports, short links and internationalized names. An official-looking name does not override a threat match. Low risk concerns the address only. Compromised hosts, user content, hidden redirects and new threats may go undetected.

The three estimates come from character TF-IDF with SGD, Random Forest and XGBoost. A logistic stack combines them. The rule verdict is separate. Signed terms explain the linear classifier only. The model comparison also measures the change in ensemble score when a single model score is replaced with 50%. If the ensemble fails, the dashboard labels any available older models as comparison only. Never load joblib files from untrusted sources.

## Privacy and optional checks

History is off by default. The previous SQLite database is no longer read or written. Remove historical data separately according to your retention policy. Only use public links without credentials. A Streamlit server receives inputs, including uploaded files. Session history keeps domains and verdicts only. Feedback stays in the session until exported. Neither feedback nor history automatically retrains models.

- Single scans default to sending the origin to [Google Safe Browsing](https://developers.google.com/safe-browsing/reference/rest/v5/urls/search) and the hostname to [VirusTotal](https://docs.virustotal.com/reference/domain-info). Users can turn either check off for the session. Set SAFE_BROWSING_KEY or VT_API_KEY as private environment variables or top-level Streamlit secrets. Follow the providers' terms and quotas. No keys are required for local scans. If the v5 reply is unreadable, the scanner retries the same origin through Google's v4 Lookup API. Results for origins cannot rule out malicious paths.
- The VirusTotal report uses historical DNS, certificate and registration data when present. It does not perform a TLS handshake. QR and bulk scans do not use online lookups.
- Optional manual HTML review inspects user-supplied public snapshots separately. It cannot verify the source, follow redirects or execute scripts. Its findings are separate from the address verdict.
- For an authorized OpenPhish text feed or verified online PhishTank CSV, run python import_feed.py PATH. Refresh manually and restart after changes. Exact URL hashes are local. A stale list can produce false alarms and missed detections.
- Limits are per session. Use deployment-level throttling for a public service.

## Training and evaluation

See [Project report](PROJECT_REPORT.md) and [metrics](metrics.json). Reproduce with the [UCI PhiUSIIL dataset](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset) by Prasad and Chandra (2024), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Save the supplied CSV as dataset/phishing.csv. Labels in the source are 0 for phishing and 1 for legitimate.

    python train_model.py dataset/phishing.csv

Training writes models/ensemble.joblib and metrics.json. The two older joblib files are retained for degraded mode. Verify that all tests pass before deploying a retrained model.

### Saved-page experiment
Run `python train_snapshot.py dataset/phishing.csv` to rebuild the separate HTML model. After a single scan, Optional offline page review accepts existing public HTML. Do not visit suspicious sites to collect pages. The offline classifier uses approximate static counts and never replaces the address verdict. See PROJECT_REPORT.md for the distinction between the published dataset features and the app parser.

### Automatic page analysis

In Single URL mode the default public HTML check sends a cookie-free GET to the destination including the path. The destination may log the request. Do not submit private or one-time links. Query strings are never sent. Links with non-tracking query parameters, user information, IP literals, unusual ports, recognized action paths and strong threats are skipped. Bulk and QR modes stay local.

The short-lived worker receives no application environment secrets. It checks public IPv4 destinations, connects to a validated address with hostname TLS verification, allows two same-host HTTPS redirects, limits the page to 500 KB and times out after nine seconds. It returns numeric features only. It runs no scripts and makes no subresource requests. This process is not a dedicated network sandbox. For production use enforce egress filtering and deployment-level quotas.

The page contributes 70% and the hostname 30% to the combined score. A score at or above 50% adds a warning. A low page score never cancels address or reputation warnings. The PDF includes the analysis status. When the page is unavailable the original address verdict remains in place.

Run python benchmark_combined.py dataset/phishing.csv with the two released models to reproduce combined_metrics.json. Results are conditional on supplied page attributes being available. For methodology and limitations see PROJECT_REPORT.md.
