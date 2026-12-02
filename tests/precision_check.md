## Methodology

Two random samples of 50 Presidio detections were evaluated and classified as true positives or false positives.

## Results

| Metric | Before optimisation | After optimisation |
|---|---:|---:|
| Sample size | 50 | 50 |
| True positives | 19 | 43 |
| False positives | 31 | 7 |
| Precision | 38% | 86% |

Precision = TP / (TP + FP)

Final precision = 43 / 50 = 86%.

## Optimisation

Column-based filters were introduced to reduce incorrect date and phone number detections. Measured precision improved by 48 percentage points.

## Limitations

The seven remaining false positives concern PERSON entities. Recall was not measured.

The results apply to the annotated samples from the original seven source CSV files, using the en_core_web_lg spaCy model.

## Validation

- 8 automated tests passed.
- 22 independent erasure checks passed.
- Zero Presidio findings in the checked text fields of the retained support tickets for customer 10423 and linked account 11233.

## Evidence

- `precision_sample_baseline.csv`
- `precision_sample.csv`
- `precision_check.py`