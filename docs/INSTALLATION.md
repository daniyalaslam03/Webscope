# Installation Guide

WebScope requires Kali Linux for full functionality, though the CLI foundation is platform-agnostic for development/unit testing.

## Prerequisites
- Python 3.9+
- pip
- Virtual environment support

## Setup
1. Clone the repository:
   ```bash
   git clone https://github.com/daniyalaslam03/Webscope.git
   cd Webscope
   ```

2. Create a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Install in editable mode:
   ```bash
   pip install -e .
   ```

4. Verify installation:
   ```bash
   webscope --version
   webscope --check
   ```
