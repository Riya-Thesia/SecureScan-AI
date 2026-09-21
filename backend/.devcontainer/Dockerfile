FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Create vscode non-root user
RUN useradd -m -s /bin/bash vscode

# Set working directory inside sandbox
WORKDIR /workspace

USER vscode
