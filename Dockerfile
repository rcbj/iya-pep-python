# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
FROM python:3.11-slim AS test
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir ".[test]" \
    && pytest -q
