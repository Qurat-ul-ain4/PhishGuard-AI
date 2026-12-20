# PhishGuard AI v2.2
Information Security · URL classification and risk explanations

## Why the detector changed

The supplied PhiUSIIL CSV contains 134,850 legitimate addresses with no nonempty paths or queries. Training directly on full URLs risks learning collection artifacts. The initial ZIP assigned 84.9/100 to a synthetic LinkedIn profile. A profile, a job and the homepage now have identical hostname inputs. The new training process does not create fake legitimate labels or claim to have collected an independent real-world corpus.

## Method

The training script converts internationalized hostnames to ASCII, removes a leading www, collapses duplicate hosts and drops hosts with conflicting labels. The bundled Public Suffix List includes private suffixes. Domain groups stay in one partition. Base training used 131,596 hosts, logistic stacking 21,349, threshold selection 32,661 and final testing 33,430. Models use character two-grams through five-grams or 44 numeric features covering character diversity, digit and consonant runs, suffixes, subdomain depth and related patterns. Length of the full URL never contributes to the score.

The upper cutoff is the 99th percentile of legitimate validation scores using the higher observed quantile. The lower cutoff uses the tenth percentile of phishing validation scores capped at 0.4. The score measures model patterns and is not a verified probability. Host recognition can reduce intermediate uncertainty. Confirmed feed matches, user information, brand confusion and other warnings take priority. An unknown educational domain is not assumed safe. AIOU portal identification follows the [university guide](https://www.aiou.edu.pk/sites/default/files/2026-05/Student%20CMS%20Guide%20May%202026.pdf).

## Held-out hostname results

| Actual class | Below upper threshold | At or above upper threshold |
| --- | ---: | ---: |
| Legitimate | 19,957 | 199 |
| Phishing | 4,081 | 9,193 |

The upper threshold produces 87.20% accuracy, 97.88% precision, 69.26% recall and a 0.99% false positive rate. Many phishing hosts fall below that threshold. Some receive caution or stronger rule alerts. These figures describe only the hostname ensemble. They do not measure the final verdict, live reputation or future performance. The older ZIP used a different split and sample unit, so direct improvement percentages would be misleading.

## Comparison with v2.1

The previous operating point correctly classified 28,026 of the same 33,430 hosts (83.83% accuracy). The new one correctly classifies 29,150. It catches 1,123 additional phishing hosts with one fewer false alarm. Both versions target about 1% false positives on validation. At the old cutoff the new classifier also improved recall, but produced 251 false positives. The released cutoff is 0.8193. The holdout was reused for comparison, so a new time-separated sample is still needed for independent verification.

## Verification and limitations

The regression suite includes 50 path variations across ten hosts, controlled examples of embedded destinations, an official AIOU address, synthetic portal paths, invalid inputs, privacy, offline HTML, QR, PDF, fallback, bulk scans and Streamlit session behavior. The API tests use simulated responses. No student account, live page or private link was accessed. A domain can be compromised or host user content. Live DNS and TLS verification, redirect traversal, independent time-based testing, externally audited labels and full ensemble attribution remain outside this release. See README for reproducibility, dataset licence and privacy boundaries.
