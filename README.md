# Orchestration Service

Gateway and orchestrator service for the Dependency Scanner microservices platform.

## Overview

The Auth Service is the single entry point for all client requests. It orchestrates communication with the Scanner Service and Integration Service, managing the complete workflow of dependency scanning and automated fix creation.

## Features

- **Gateway Pattern**: Single entry point for all client requests
- **Service Orchestration**: Coordinates Scanner and Integration services
- **JWT Token Management**: Issues tokens for internal service-to-service communication
- **Async Job Processing**: Supports both synchronous and asynchronous processing
- **Job Management**: Track, list, and manage scan-and-fix jobs
- **Health Monitoring**: Health checks for service and dependencies

## Endpoints

### Client-Facing Endpoints

- `POST /api/v1/scan` - Scan repository for vulnerabilities
- `POST /api/v1/scan-and-fix` - Scan and create JIRA issues + GitHub PRs
- `GET /api/v1/jobs/{job_id}` - Get job status and results
- `GET /api/v1/jobs` - List all jobs with pagination
- `DELETE /api/v1/jobs/{job_id}` - Cancel/delete a job
- `GET /health` - Health check
- `GET /status` - Service status with dependency health

## Environment Variables

See `.env.example` for all required environment variables.

## Running the Service

### Local Development

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```

### Docker

```bash
docker build -t auth-service .
docker run -p 8000:8000 --env-file .env auth-service
```

## Architecture

The Auth Service:
1. Accepts client requests with all necessary credentials
2. Validates input parameters
3. Calls Scanner Service internally to get vulnerabilities
4. (For scan-and-fix) Calls Integration Service to create issues/PRs
5. Returns aggregated results to client

## Logging

- All logs use IST (Asia/Kolkata) timezone
- HTTP request logs use Apache Combined Log Format
- Application logs use structured JSON format
- NTP clock synchronization on startup

