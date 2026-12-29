# ReportForge

Turn raw penetration test findings (CSV or JSON) into a clean Markdown or HTML report.

## Features
- Calculates CVSS v3.1 base scores and severity from the vector
- Sorts findings by risk and adds a severity summary
- Validates input and escapes HTML in findings
- No third-party dependencies

## Usage
Requires Python 3.8 or newer.

    python -m reportforge examples/findings.csv -o report.html
    python -m reportforge examples/findings.csv -o report.md -t "Demo Assessment"

## Input fields
| Field | Required |
|---|---|
| title, cvss_vector, description, remediation | Yes |
| cwe, asset | No |

JSON input is a list of objects with the same field names.

## Tests

    python -m unittest discover -s tests -v

## Note
All sample data is fictional. Do not commit real client findings.

## License
MIT

## Sample output

![Sample report](screenshot.png)
