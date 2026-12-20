# PhishGuard AI v2
Information Security · URL classification and risk explanations

## Why the detector changed

The supplied PhiUSIIL CSV contains 134,850 legitimate addresses with no nonempty paths or queries. Training directly on full URLs risks learning collection artifacts. The initial ZIP assigned 84.9/100 to a synthetic LinkedIn profile. A profile, a job and the homepage now have identical hostname inputs. The new training process does not create fake legitimate labels or claim to have collected an independent real-world corpus.

## Method

The training script converts internationalized hostnames to ASCII, removes a leading www, collapses duplicate hosts and drops hosts with conflicting labels. The bundled Public Suffix List includes private suffixes. Domain groups stay in one partition. Base training used 131,596 hosts, logistic stacking 21,349, threshold selection 32,661 and final testing 33,430. Models use character trigrams through five-grams or eight numeric hostname features. Length of the full URL never contributes to the score.

The upper cutoff is the 99th percentile of legitimate validation scores with a floor of 0.5. The lower cutoff uses the tenth percentile of phishing validation scores capped at 0.4. The score measures model patterns and is not a verified probability. Host recognition can reduce intermediate uncertainty. Confirmed feed matches, user information, brand confusion and other warnings take priority. An unknown educational domain is not assumed safe. AIOU portal identification follows the [university guide](https://www.aiou.edu.pk/sites/default/files/2026-05/Student%20CMS%20Guide%20May%202026.pdf).

## Held-out hostname results

| Actual class | Below upper threshold | At or above upper threshold |
| --- | ---: | ---: |
| Legitimate | 19,956 | 200 |
| Phishing | 5,204 | 8,070 |

The upper threshold produces 97.58% precision, 60.80% recall and a 0.99% false positive rate. Many phishing hosts fall below that threshold. Some receive caution or stronger rule alerts. These figures describe only the hostname ensemble. They do not measure the final verdict, live reputation or future performance. The older ZIP used a different split and sample unit, so direct improvement percentages would be misleading.

## Verification and limitations

The regression suite includes 50 path variations across ten hosts, controlled examples of embedded destinations, an official AIOU address, synthetic portal paths, invalid inputs, privacy, offline HTML, QR, PDF, fallback, bulk scans and Streamlit session behavior. The API tests use simulated responses. No student account, live page or private link was accessed. A domain can be compromised or host user content. Live DNS and TLS verification, redirect traversal, independent time-based testing, externally audited labels and full ensemble attribution remain outside this release. See README for reproducibility, dataset licence and privacy boundaries.
