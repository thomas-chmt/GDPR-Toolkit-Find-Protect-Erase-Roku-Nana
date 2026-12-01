# PII Detection — Precision Check

**Author:** Thomas Murphy  
**Role:** Quality & Privacy  
**Project:** GDPR Toolkit — Find, Protect, Erase

## 1. Objective

Evaluate the precision of the Microsoft Presidio scanner and assess the impact of contextual filtering on ShopFast data.

## 2. Methodology

- Scan all seven ShopFast CSV files using Microsoft Presidio and the Steward's PII inventory.
- Use a confidence threshold of 0.4.
- Evaluate Presidio detections independently of inventory-based schema rules.
- Review 50 randomly sampled detections per scanner version, using different reproducible random seeds (42 for the baseline and 43 for the optimized version, subject to confirmation in the sampling script).
- Classify each detection as TRUE when the detected entity type is appropriate in context, or FALSE otherwise.
- Record labels and explanations in `precision_sample_baseline.csv` and `precision_sample.csv`.
- Review raw source values locally; do not include them in the shared annotation files.

Annotations were prepared with AI assistance and should be validated by the author.

## 3. Scanner improvements

The baseline error analysis identified irrelevant DATE_TIME and PHONE_NUMBER detections in identifiers, amounts, categorical fields and other technical columns.

The optimized scanner applies column-specific exclusion rules, rejects isolated digit-only date detections and rejects phone detections containing fewer than seven digits. The confidence threshold remains unchanged.

## 4. Results

| Metric | Baseline | Optimized |
|---|---:|---:|
| CSV files scanned | 7 | 7 |
| Total findings | 49,410 | 41,600 |
| Presidio findings | 17,512 | 9,702 |
| Schema-rule findings | 31,898 | 31,898 |
| Sample size | 50 | 50 |
| True positives | 19 | 43 |
| False positives | 31 | 7 |
| Precision | 38% | 86% |

Precision = TP / (TP + FP)

Baseline: 19 / 50 = 38%  
Optimized: 43 / 50 = 86%

The observed sample precision increased by 48 percentage points. Presidio findings decreased by 7,810 (44.6%); these removed findings are not all independently confirmed false positives.

## 5. Optimized sample by entity type

| Entity type | Sample size | TP | FP | Precision |
|---|---:|---:|---:|---:|
| DATE_TIME | 17 | 17 | 0 | 100% |
| PERSON | 22 | 15 | 7 | 68.2% |
| PHONE_NUMBER | 6 | 6 | 0 | 100% |
| EMAIL_ADDRESS | 3 | 3 | 0 | 100% |
| LOCATION | 2 | 2 | 0 | 100% |
| **Total** | **50** | **43** | **7** | **86%** |

The seven remaining false positives were city names (4), street names (2), and a supplier company name (1) misclassified as PERSON.

## 6. Privacy controls and limitations

Only synthetic ShopFast data is used. Shared reports contain source locations, entity types and labels rather than raw personal values. Local review files must not be committed.

Account creation dates are treated as personal data in accordance with the inventory. A detected street-name component is accepted as LOCATION when it forms part of a customer address; this does not demonstrate complete address detection. Phone numbers are assessed by format and context, not verified as active numbers.

The two precision estimates use different samples. Small category sample sizes limit generalization. No IBAN or CREDIT_CARD findings occurred in the optimized sample, so their precision cannot be estimated from this review.

Recall is not measured. Filtering may suppress genuine unexpected PII, and lower finding counts do not prove complete coverage. Future work should test removed findings, known PII in free text, and residual identifiers after erasure.

## 7. Conclusion

The optimized scanner achieved an observed precision of 86% on the reviewed sample, compared with 38% for the baseline. Contextual filtering substantially reduced irrelevant findings while maintaining the inventory-based classifications. Further validation should focus on person-versus-location ambiguity, free-text coverage and erasure verification.
