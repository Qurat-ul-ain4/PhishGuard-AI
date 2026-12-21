# PhishGuard AI v2.4
Information Security · URL classification and risk explanations

## Why the detector changed

The supplied PhiUSIIL CSV contains 134,850 legitimate addresses with no nonempty paths or queries. Training directly on full URLs risks learning collection artifacts. The initial ZIP assigned 84.9/100 to a synthetic LinkedIn profile. A profile, a job and the homepage now have identical hostname inputs. The new training process does not create fake legitimate labels or claim to have collected an independent real-world corpus.

## Method

The training script converts internationalized hostnames to ASCII, removes a leading www, collapses duplicate hosts and drops hosts with conflicting labels. The bundled Public Suffix List includes private suffixes. Domain groups stay in one partition. Base training used 131,596 hosts, logistic stacking 21,349, threshold selection 32,661 and final testing 33,430. Models use boundary-marked character two-grams through five-grams or 44 numeric features covering character diversity, digit and consonant runs, suffixes, subdomain depth and related patterns. Length of the full URL never contributes to the score.

The upper cutoff is the 99th percentile of legitimate validation scores using the higher observed quantile. The lower cutoff uses the tenth percentile of phishing validation scores capped at 0.4. The score measures model patterns and is not a verified probability. Host recognition can reduce intermediate uncertainty. Confirmed feed matches, user information, brand confusion and other warnings take priority. An unknown educational domain is not assumed safe. AIOU portal identification follows the [university guide](https://www.aiou.edu.pk/sites/default/files/2026-05/Student%20CMS%20Guide%20May%202026.pdf).

## Held-out hostname results

| Actual class | Below upper threshold | At or above upper threshold |
| --- | ---: | ---: |
| Legitimate | 19,945 | 211 |
| Phishing | 3,928 | 9,346 |

At the 0.8067 cutoff chosen on validation, hostname accuracy is 87.62%, recall 70.41%, precision 97.79% and the false positive rate 1.05%. On the same 33,430 hosts, v2.2 had 87.20% accuracy and 69.26% recall. This update catches 153 more phishing hosts and produces 12 more false alarms. These are ensemble metrics before rules and reputation checks. Repeatedly comparing versions on this holdout makes independent validation necessary.

## Target check

No validation threshold achieved 95% on both metrics. The high-recall candidate yielded 95.48% recall but only 65.94% accuracy on the test set, including 10,787 false positives. It is not deployed. See metrics.json for the separate validation and test results.

## Optional HTML classifier

A separate HistGradientBoosting model was fitted to 15 supplied page attributes with 190,191 training records and 45,604 test records separated by domain. Test accuracy was 99.16% and recall 98.50% (102 false positives and 280 misses). This is a different task and split. Those numbers apply only to precomputed PhiUSIIL attributes. Differences in how the dataset was collected can inflate them. Static parsing in html_features.py approximates these fields, including stylesheet and social link counts. Raw HTML accuracy remains unmeasured. Static uploads cannot establish the source or evaluate dynamically rendered content. The app displays this experimental result separately.

## Paired benchmark

The evaluation reconstructs both models’ original holdouts. It keeps one record per hostname from the intersection and excludes any domain used to fit, calibrate or select a threshold for either model. The fixed combined score uses 70% page and 30% hostname with a threshold of 0.5. Of 6,653 hosts, the paired classifier correctly classified 4,099 legitimate and 2,531 phishing hosts. It flagged 11 legitimate hosts and missed 12 phishing hosts. Accuracy was 99.65% and recall 99.53%.

These numbers describe a classifier on precomputed dataset features. They do not measure the live fetcher, access-denied pages, fallback cases, the final rule-based verdict or a new independent sample. The public scanner needs a separate prospective evaluation before claiming 95% live performance.

## Verification and limitations

The regression suite includes 50 path variations across ten hosts, controlled examples of embedded destinations, an official AIOU address, synthetic portal paths, invalid inputs, privacy, offline HTML, QR, PDF, fallback, bulk scans and Streamlit session behavior. The API tests use simulated responses. No student account, live page or private link was accessed. A domain can be compromised or host user content. Cross-host redirects, independent time-based testing, externally audited labels and full ensemble attribution remain outside this release. See README for reproducibility, dataset licence and privacy boundaries.
