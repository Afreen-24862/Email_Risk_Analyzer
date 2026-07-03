# Contributing to Email Risk Analyzer

Thanks for your interest in improving Email Risk Analyzer! This document explains
how to set up the project locally and the conventions used across the codebase.

## Getting Started

1. Fork and clone the repository.
2. Create a virtual environment and install dependencies:

   ```bash
   python -m venv venv
   source venv/bin/activate   # venv\Scripts\activate on Windows
   pip install -r requirements.txt
   ```

3. Run the app locally:

   ```bash
   python app.py
   ```

4. Run the test suite before submitting changes:

   ```bash
   pytest tests/ -v
   ```

## Code Style

- Follow **PEP 8**. Use 4-space indentation and descriptive names.
- Add **type hints** to all new function signatures.
- Every public function/class should have a **docstring** explaining its purpose,
  arguments, and return value.
- Keep modules focused: detection logic belongs in `risk_engine.py`, orchestration
  in `analysis.py`, persistence in `database.py`, and Flask routes in `app.py`.
- Prefer small, composable functions over long monolithic ones.

## Adding a New Threat Detector

New phishing/scam patterns should be added to `risk_engine.py`:

1. Add your phrase list or regex pattern near the top of the file.
2. Write a `_check_<name>` method that returns a `ThreatFinding` (or `None`).
3. Register the new check inside `RiskEngine.analyze()`.
4. Add a corresponding recommendation in `get_recommendations()` if relevant.
5. Add unit tests in `tests/test_risk_engine.py` covering both positive and
   negative cases.

## Submitting Changes

1. Create a feature branch: `git checkout -b feature/my-improvement`.
2. Make your changes with clear, atomic commits.
3. Ensure `pytest` passes and the app still runs without errors.
4. Open a pull request describing the change and its motivation.

## Reporting Bugs

Please open an issue including:
- Steps to reproduce
- Expected vs. actual behavior
- Python version and OS

## Code of Conduct

Be respectful and constructive. This project exists to help people stay safe
online — contributions should reflect that spirit.
