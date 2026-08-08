# TLS Deployment Analyser

This repository contains the measurement code used to study TLS deployment across a fixed sample of popular websites. The tool records externally visible TLS, certificate, HTTP redirect and HSTS behaviour. It then converts the saved evidence into CSV tables and applies the classification rules used in the dissertation.

The scanner performs controlled client-offer tests. It does not perform an active downgrade attack, exploit vulnerabilities or download website page bodies.

## Project structure

| File | Purpose |
|---|---|
| `tranco_sample.py` | Creates a reproducible domain sample from a downloaded Tranco list. |
| `scan_settings.py` | Stores the fixed scan settings and client-profile definitions. |
| `tls_audit.py` | Runs or resumes the measurement and saves one JSON file per domain. |
| `observation_helpers.py` | Records certificate, HTTPS, redirect and HSTS observations. |
| `profile_checks.py` | Runs fresh TLS connections with restricted client offers. |
| `validate_scanner.py` | Checks the scanner against endpoints with known TLS, certificate and web behaviour. |
| `analyse_results.py` | Converts nested JSON evidence into domain and profile CSV tables. |
| `classify_results.py` | Applies the dissertation's evidence-classification rules. |
| `tests/` | Contains offline tests for sampling, scanning, validation and classification logic. |

`Data_gathered_from_TLS_scanner_charts.xlsx` contains the analysis workbook and dissertation figures.

## Recorded environment

The final measurement run used:

- Microsoft Windows
- Python 3.9.12
- OpenSSL 1.1.1w
- Final run ID: `pilot_run_014`
- Result schema version: 2

The Python and OpenSSL versions matter because the available TLS versions and cipher offers depend partly on the local TLS library.

## Requirements

The scanner and processing pipeline use the Python standard library. The test suite requires `pytest`:

```powershell
python -m pip install pytest
```

## Input data

The sample generator expects the downloaded Tranco list at:

```text
data/tranco/tranco_full.csv
```

The expected source format is one row per website:

```text
rank,domain
```

The final selected sample is stored at:

```text
data/samples/tranco-sample-10000.csv
```

The sample CSV records the rank, domain, Tranco list identifier, selected rank range and fixed random seed.

## Workflow

### 1. Create the study sample

```powershell
python tranco_sample.py --study-10000
```

### 2. Run the known-answer validation

```powershell
python validate_scanner.py
```

This command contacts known TLS and web test endpoints. The validation should be completed before starting a measurement run.

### 3. Review the scan plan

Running the scanner without `--run` prints the selected domains without making network connections:

```powershell
python tls_audit.py
```

### 4. Start the measurement

```powershell
python tls_audit.py --run
```

The scanner waits five seconds between domains and saves each result immediately. A saved run can be resumed:

```powershell
python tls_audit.py --run --resume pilot_run_014
```

### 5. Create the summary tables

```powershell
python analyse_results.py pilot_run_014
```

### 6. Apply the classification rules

```powershell
python classify_results.py pilot_run_014
```

## Evidence and outputs

Raw results are stored under `data/raw_results/pilot_run_NNN/`. Each domain has one readable JSON file containing:

- run and sample information;
- DNS and connection status;
- negotiated TLS version and cipher;
- certificate and hostname validation evidence;
- HTTP redirect and HSTS evidence;
- restricted client-profile observations; and
- recorded errors.

Offline processing creates the following files under `data/processed_results/`:

```text
pilot_run_NNN_summary.csv
pilot_run_NNN_profile_summary.csv
pilot_run_NNN_classified.csv
pilot_run_NNN_profile_classified.csv
validation_results.csv
web_validation_results.csv
```

The raw and processed evidence directories are ignored by Git because they contain large measurement outputs. They can be provided separately when required for reproducibility or assessment.

## Tests

The tests use controlled local inputs and do not contact measurement targets:

```powershell
python -m pytest -q
```

At the current revision, all 68 tests pass.

## Measurement scope

The project measures one externally visible snapshot from one network location and one Python/OpenSSL environment. Results may change with time, location, DNS responses, trust stores and server configuration.

The tool does not perform vulnerability exploitation, full cipher-suite enumeration, browser fingerprint emulation, certificate revocation checking or full website crawling. Unknown evidence is kept separate from confirmed failure.
