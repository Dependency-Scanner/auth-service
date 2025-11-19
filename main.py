"""
Auth Service - Gateway and Orchestrator for Dependency Scanner Platform
"""
import asyncio
import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from uuid import uuid4

import httpx
import ntplib
import redis.asyncio as aioredis
from fastapi import BackgroundTasks, Body, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, HttpUrl

from app.config import settings
from app.exceptions import ServiceException
from app.jwt_utils import create_internal_jwt_token
from app.logging_config import setup_logging
from app.models import (
    JobStatusResponse,
    JobsListResponse,
    PaginationInfo,
    ScanAndFixRequest,
    ScanAndFixResponse,
    ScanRequest,
    ScanResponse,
    ServiceHealthResponse,
    ServiceStatusResponse,
    Vulnerability,
)

# Setup logging
logger = setup_logging()

# Global variables
start_time = time.time()
redis_client: Optional[aioredis.Redis] = None
scanner_service_url: str = os.getenv("SCANNER_SERVICE_URL", "http://scanner-service:8000")
integration_service_url: str = os.getenv("INTEGRATION_SERVICE_URL", "http://integration-service:8000")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager for startup and shutdown"""
    global redis_client
    
    # Startup
    logger.info("Starting Auth Service...")
    
    # Sync NTP clock
    try:
        ntp_client = ntplib.NTPClient()
        response = ntp_client.request('pool.ntp.org', version=3)
        system_time = time.time()
        ntp_time = response.tx_time
        drift = abs(ntp_time - system_time)
        
        if drift > 1.0:  # More than 1 second drift
            logger.warning(f"Clock drift detected: {drift:.2f} seconds")
        else:
            logger.info(f"Clock synchronized. Drift: {drift:.3f} seconds")
    except Exception as e:
        logger.error(f"Failed to sync NTP clock: {e}")
    
    # Initialize Redis
    try:
        redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
        redis_client = await aioredis.from_url(redis_url, decode_responses=True)
        await redis_client.ping()
        logger.info("Redis connection established")
    except Exception as e:
        logger.error(f"Failed to connect to Redis: {e}")
        redis_client = None
    
    yield
    
    # Shutdown
    logger.info("Shutting down Auth Service...")
    if redis_client:
        await redis_client.close()


app = FastAPI(
    title="Dependency Scanner Auth Service",
    description="""
    Gateway and orchestrator for dependency scanning microservices.
    
    ## Features
    
    * **Scan Repository**: Scan a repository for vulnerable dependencies
    * **Scan and Fix**: Scan repository, create JIRA tickets, and create GitHub PRs automatically
    * **Job Management**: Track and manage async scan-and-fix jobs
    * **Health Monitoring**: Service health and status endpoints
    
    ## Authentication
    
    All endpoints require proper authentication. Internal endpoints use JWT tokens.
    """,
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    tags_metadata=[
        {
            "name": "Scanning",
            "description": "Repository scanning endpoints",
        },
        {
            "name": "Jobs",
            "description": "Job management and status tracking",
        },
        {
            "name": "Health",
            "description": "Health check and service status",
        },
    ],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(ServiceException)
async def service_exception_handler(request, exc: ServiceException):
    """Handle custom service exceptions"""
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.message, "detail": exc.detail},
    )


@app.exception_handler(Exception)
async def general_exception_handler(request, exc: Exception):
    """Handle general exceptions"""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "Internal server error", "detail": str(exc)},
    )


async def call_scanner_service(repo_url: str, github_pat: str) -> ScanResponse:
    """Call Scanner Service to scan repository"""
    try:
        jwt_token = create_internal_jwt_token(
            repo_url=repo_url,
            github_pat=github_pat,
        )
        
        async with httpx.AsyncClient(timeout=300.0) as client:
            response = await client.post(
                f"{scanner_service_url}/internal/scan",
                json={"repo_url": repo_url, "github_pat": github_pat},
                headers={"Authorization": f"Bearer {jwt_token}"},
            )
            response.raise_for_status()
            return ScanResponse(**response.json())
    except httpx.HTTPError as e:
        logger.error(f"Scanner service error: {e}")
        raise ServiceException(
            message="Failed to scan repository",
            detail=str(e),
            status_code=status.HTTP_502_BAD_GATEWAY,
        )


def map_severity_to_jira_priority(severity: str) -> str:
    """
    Map vulnerability severity to JIRA priority
    
    Args:
        severity: Vulnerability severity (critical, high, medium, low)
    
    Returns:
        JIRA priority name
    """
    mapping = {
        "critical": "High",  # Blocker not available in this JIRA instance
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    }
    return mapping.get(severity.lower(), "Medium")


def map_severity_to_jira_urgency(severity: str) -> str:
    """
    Map vulnerability severity to JIRA urgency (customfield_25541)
    
    Args:
        severity: Vulnerability severity (critical, high, medium, low)
    
    Returns:
        JIRA urgency value
    """
    mapping = {
        "critical": "High",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
    }
    return mapping.get(severity.lower(), "Medium")


def build_jira_fields(
    package_name: str,
    current_version: str,
    safe_version: str,
    vulnerabilities: List[Vulnerability],
    repo_url: str,
    jira_project_id: str,
    jira_assignee_id: Optional[str],
    jira_reporter_id: str,
    jira_custom_fields: Optional[Dict] = None,
) -> Dict:
    """
    Build JIRA fields payload for a package (with all CVEs grouped)
    
    Auto-generated fields: project, summary, description, issuetype, priority, labels, assignee
    Custom fields: merged from jira_custom_fields parameter
    
    Args:
        package_name: Package name
        current_version: Current version
        safe_version: Safe version
        vulnerabilities: List of vulnerabilities for this package
        repo_url: Repository URL for file links
        jira_project_id: JIRA project ID
        jira_assignee_id: JIRA assignee ID (optional)
        jira_reporter_id: JIRA reporter ID
        jira_custom_fields: Optional custom fields (components, versions, customfield_xxxxx, etc.)
    
    Returns:
        Complete JIRA fields dict
    """
    # Determine highest severity and priority
    severities = [v.severity.lower() for v in vulnerabilities]
    highest_severity = max(severities, key=lambda s: ["low", "medium", "high", "critical"].index(s) if s in ["low", "medium", "high", "critical"] else 0)
    priority = map_severity_to_jira_priority(highest_severity)
    urgency = map_severity_to_jira_urgency(highest_severity)
    
    # Build CVE links and file links
    cve_links = []
    file_links = []
    cve_details = []
    
    for vuln in vulnerabilities:
        # CVE link
        cve_link = f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={vuln.cve}"
        cve_links.append(f"* [{vuln.cve}]({cve_link})")
        
        # File link (if file_path is available)
        if vuln.file_path:
            # Convert file path to GitHub blob URL
            file_url = f"{repo_url.rstrip('/')}/blob/main/{vuln.file_path}"
            file_links.append(f"* [{vuln.file_path}]({file_url})")
        
        # CVE details
        cve_details.append(f"""
**{vuln.cve}** - {vuln.severity.upper()}
* CVE Link: {cve_link}
* Description: {vuln.description or "No description available"}
""")
    
    # Remove duplicate file links
    file_links = list(dict.fromkeys(file_links))  # Preserves order
    
    # Build enhanced issue description with CVE details
    issue_description = f"""
Vulnerability: {highest_severity.upper()}

**Package:** {package_name}
**Current Version:** {current_version}
**Safe Version:** {safe_version}

**CVEs Affected ({len(vulnerabilities)}):**
{chr(10).join(cve_links)}

**CVE Details:**
{chr(10).join(cve_details)}

**File Paths:**
{chr(10).join(file_links) if file_links else "N/A"}

**Package Manager:**
{vulnerabilities[0].package_manager or "N/A"}

This issue was automatically created by the Dependency Scanner service.
"""
    
    # Build auto-generated JIRA fields
    fields = {
        "project": {"key": jira_project_id},
        "summary": f"OSS Security of {package_name}: {current_version}",
        "description": issue_description,
        "issuetype": {"name": "Bug"},
        "priority": {"name": priority},
        "labels": ["scanner", "dependency", highest_severity.lower()] + [f"cve-{v.cve}" for v in vulnerabilities],
    }
    
    # Add assignee if provided
    if jira_assignee_id:
        fields["assignee"] = {"name": jira_assignee_id}
    
    # Note: reporter field is not set - JIRA will automatically use the authenticated user (PAT owner)
    
    # Merge custom fields if provided
    if jira_custom_fields:
        # Replace {urgency} placeholder in custom fields
        def replace_urgency_placeholder(obj):
            """Recursively replace {urgency} placeholder"""
            if isinstance(obj, dict):
                return {k: replace_urgency_placeholder(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [replace_urgency_placeholder(item) for item in obj]
            elif isinstance(obj, str):
                return obj.replace("{urgency}", urgency)
            else:
                return obj
        
        # Replace {urgency} placeholder in custom fields
        jira_custom_fields = replace_urgency_placeholder(jira_custom_fields)
        
        # Merge custom fields into fields dict (custom fields override auto-generated ones if needed)
        fields.update(jira_custom_fields)
    
    return fields


async def call_integration_service(
    vulnerabilities: List[Vulnerability],
    repo_url: str,
    github_pat: str,
    jira_server_url: str,
    jira_pat: str,
    jira_project_id: str,
    jira_assignee_id: Optional[str],
    jira_reporter_id: str,
    jira_custom_fields: Optional[Dict] = None,
    dry_run: bool = False,
) -> Dict:
    """Call Integration Service to create JIRA issues and GitHub PRs (generic, with deduplication)"""
    logger.info(f"Preparing to create JIRA issues for {len(vulnerabilities)} vulnerabilities")
    try:
        jwt_token = create_internal_jwt_token(
            repo_url=repo_url,
            github_pat=github_pat,
            jira_server_url=jira_server_url,
            jira_pat=jira_pat,
            jira_project_id=jira_project_id,
            jira_assignee_id=jira_assignee_id,
            jira_reporter_id=jira_reporter_id,
        )
        
        # Group vulnerabilities by package_name + current_version + safe_version (deduplication)
        # This ensures one JIRA issue and one PR per unique package+version combination
        package_groups: Dict[str, List[Vulnerability]] = {}
        for vuln in vulnerabilities:
            # Create unique key: package_name + current_version + safe_version
            group_key = f"{vuln.package_name}::{vuln.current_version}::{vuln.safe_version}"
            if group_key not in package_groups:
                package_groups[group_key] = []
            package_groups[group_key].append(vuln)
        
        logger.info(f"Deduplication: Found {len(vulnerabilities)} vulnerabilities, grouped into {len(package_groups)} unique package+version combinations")
        for group_key, vulns in package_groups.items():
            logger.info(f"  Group '{group_key}': {len(vulns)} vulnerabilities")
        
        # Build JIRA issue requests and GitHub PR requests (one per package)
        jira_issue_requests = []
        github_pr_requests = []
        vulnerability_inputs = []
        
        logger.info(f"Grouped vulnerabilities into {len(package_groups)} unique package+version combinations. Creating JIRA issues...")
        
        for group_key, package_vulns in package_groups.items():
            # Use the first vulnerability for version info (they should all be the same package+version)
            first_vuln = package_vulns[0]
            package_name = first_vuln.package_name
            
            # Build JIRA fields with all CVEs for this package
            logger.info(f"Building JIRA fields for package: {package_name} (version: {first_vuln.current_version} -> {first_vuln.safe_version})")
            fields = build_jira_fields(
                package_name=package_name,
                current_version=first_vuln.current_version,
                safe_version=first_vuln.safe_version,
                vulnerabilities=package_vulns,
                repo_url=repo_url,
                jira_project_id=jira_project_id,
                jira_assignee_id=jira_assignee_id,
                jira_reporter_id=jira_reporter_id,
                jira_custom_fields=jira_custom_fields,
            )
            
            jira_issue_requests.append({
                "server_url": jira_server_url,
                "pat": jira_pat,
                "api_version": "2",  # Default to API v2
                "fields": fields,
            })
            logger.info(f"Added JIRA issue request for {package_name} with fields: project={fields.get('project', {}).get('key')}, summary={fields.get('summary', '')[:50]}...")
            
            # Build GitHub PR request
            highest_severity = max([v.severity for v in package_vulns], 
                                  key=lambda s: ["low", "medium", "high", "critical"].index(s.lower()) if s.lower() in ["low", "medium", "high", "critical"] else 0)
            all_cves = ", ".join([v.cve for v in package_vulns])
            combined_description = "\n\n".join([f"**{v.cve}**: {v.description or 'No description available'}" for v in package_vulns])
            
            # Generate branch name (will be updated with JIRA ticket after creation)
            branch_name = f"fix/scanner-{uuid4().hex[:8]}-{package_name}"
            
            # Build PR title and body
            pr_title = f"[Scanner] Fix: Update {package_name} from {first_vuln.current_version} to {first_vuln.safe_version}"
            
            pr_body = f"""
## Dependency Security Update

**Package:** {package_name}
**Current Version:** {first_vuln.current_version}
**Safe Version:** {first_vuln.safe_version}

**CVEs:** {all_cves}
**Severity:** {highest_severity.upper()}

**Description:**
{combined_description}

---

This PR was automatically created by the Dependency Scanner service.
"""
            
            # Collect file paths from vulnerabilities (if available)
            dependency_file_paths = []
            for v in package_vulns:
                if v.file_path and v.file_path not in dependency_file_paths:
                    dependency_file_paths.append(v.file_path)
            
            github_pr_requests.append({
                "repo_url": repo_url,
                "github_pat": github_pat,
                "branch_name": branch_name,
                "base_branch": "main",  # Could be detected from repo, but defaulting to main
                "title": pr_title,
                "body": pr_body,
                "package_name": package_name,
                "current_version": first_vuln.current_version,
                "safe_version": first_vuln.safe_version,
                "dependency_files": dependency_file_paths,  # Optional - will auto-detect if empty
            })
            
            # Prepare vulnerability input (one per package, with all CVEs)
            vulnerability_inputs.append({
                "package_name": package_name,
                "current_version": first_vuln.current_version,
                "safe_version": first_vuln.safe_version,
                "severity": highest_severity,
                "cve": all_cves,  # All CVEs combined
                "description": combined_description,
                "advisory_link": None,
            })
        
        # Ensure counts match (Integration Service validation requirement)
        # Since we've grouped vulnerabilities, we should have matching counts
        assert len(jira_issue_requests) == len(github_pr_requests) == len(vulnerability_inputs), \
            f"Mismatch: {len(jira_issue_requests)} JIRA requests, {len(github_pr_requests)} PR requests, {len(vulnerability_inputs)} vulnerability inputs"
        
        logger.info(f"Sending {len(jira_issue_requests)} JIRA issue requests and {len(github_pr_requests)} PR requests to Integration Service (dry_run={dry_run})")
        logger.info(f"Packages to process: {[v['package_name'] for v in vulnerability_inputs]}")
        
        async with httpx.AsyncClient(timeout=300.0) as client:
            response = await client.post(
                f"{integration_service_url}/internal/create-issues-and-prs",
                json={
                    "vulnerabilities": vulnerability_inputs,
                    "repo_url": repo_url,
                    "github_pat": github_pat,
                    "jira_issue_requests": jira_issue_requests,
                    "github_pr_requests": github_pr_requests,
                    "jira_comment_requests": None,  # Will be auto-created after PR creation
                    "dry_run": dry_run,
                },
                headers={"Authorization": f"Bearer {jwt_token}"},
            )
            response.raise_for_status()
            result = response.json()
            logger.info(f"Integration Service response: {len(result.get('results', []))} results")
            return result
    except httpx.HTTPError as e:
        logger.error(f"Integration service error: {e}")
        raise ServiceException(
            message="Failed to create issues and PRs",
            detail=str(e),
            status_code=status.HTTP_502_BAD_GATEWAY,
        )


async def process_scan_and_fix_job(job_id: str, request: ScanAndFixRequest):
    """Background task to process scan-and-fix job"""
    try:
        # Update job status to processing
        if redis_client:
            await redis_client.hset(
                job_id,
                mapping={
                    "status": "processing",
                    "started_at": datetime.now().isoformat(),
                },
            )
        
        # Step 1: Call Scanner Service
        logger.info(f"Job {job_id}: Step 1 - Calling Scanner Service")
        scan_result = await call_scanner_service(str(request.repo_url), request.github_pat)
        logger.info(f"Job {job_id}: Scanner Service completed. Found {len(scan_result.vulnerabilities)} vulnerabilities")
        
        # Step 2: Call Integration Service to create JIRA issues and PRs
        logger.info(f"Job {job_id}: Step 2 - Calling Integration Service to create JIRA issues and PRs")
        integration_result = await call_integration_service(
            vulnerabilities=scan_result.vulnerabilities,
            repo_url=str(request.repo_url),
            github_pat=request.github_pat,
            jira_server_url=str(request.jira_server_url),
            jira_pat=request.jira_pat,
            jira_project_id=request.jira_project_id,
            jira_assignee_id=request.jira_assignee_id,
            jira_reporter_id=request.jira_reporter_id,
            jira_custom_fields=request.jira_custom_fields,
            dry_run=request.dry_run or False,
        )
        
        # Aggregate results
        results = []
        for vuln in scan_result.vulnerabilities:
            matching_result = next(
                (r for r in integration_result.get("results", []) if r["package_name"] == vuln.package_name),
                None,
            )
            if matching_result:
                results.append({
                    "package_name": vuln.package_name,
                    "current_version": vuln.current_version,
                    "safe_version": vuln.safe_version,
                    "severity": vuln.severity,
                    "cve": vuln.cve,
                    "jira_ticket": matching_result.get("jira_ticket"),
                    "pull_request_url": matching_result.get("pull_request_url"),
                    "status": matching_result.get("status", "created"),
                })
        
        # Store result
        if redis_client:
            await redis_client.hset(
                job_id,
                mapping={
                    "status": "completed",
                    "completed_at": datetime.now().isoformat(),
                    "result": str({
                        "repository": scan_result.repository,
                        "total_found": len(scan_result.vulnerabilities),
                        "total_processed": len(results),
                        "total_skipped": len(scan_result.vulnerabilities) - len(results),
                        "vulnerabilities": results,
                    }),
                },
            )
        
        logger.info(f"Job {job_id} completed successfully")
    except Exception as e:
        logger.error(f"Job {job_id} failed: {e}", exc_info=True)
        if redis_client:
            await redis_client.hset(
                job_id,
                mapping={
                    "status": "failed",
                    "completed_at": datetime.now().isoformat(),
                    "error": str(e),
                },
            )


@app.post(
    "/api/v1/scan",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
    tags=["Scanning"],
    summary="Scan repository for vulnerabilities",
    description="""
    Scan a GitHub repository for vulnerable dependencies.
    
    This endpoint:
    * Clones the repository
    * Detects all dependency files (package.json, requirements.txt, go.mod, pom.xml, build.gradle, Gemfile, etc.)
    * Scans dependencies for known vulnerabilities
    * Returns a list of vulnerabilities found
    
    **Note**: This is a synchronous operation. For long-running scans, use `/api/v1/scan-and-fix`.
    """,
    response_description="Scan results with list of vulnerabilities",
)
async def scan_repository(
    request: ScanRequest = Body(
        ...,
        examples={
            "default": {
                "summary": "Scan Repository Example",
                "description": "Example payload for scanning a repository",
                "value": {
                    "repo_url": "https://github.com/owner/repository",
                    "github_pat": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                    "assignee": "I578056",
                    "dry_run": False
                }
            }
        }
    )
):
    """
    Scan a GitHub repository for vulnerable dependencies
    """
    logger.info(f"Scan request received for repository: {request.repo_url}")
    
    try:
        # Call Scanner Service
        result = await call_scanner_service(str(request.repo_url), request.github_pat)
        return result
    except ServiceException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in scan: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to scan repository: {str(e)}",
        )


@app.post(
    "/api/v1/scan-and-fix",
    response_model=ScanAndFixResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Scanning"],
    summary="Scan repository and create fixes",
    description="""
    Scan a repository for vulnerabilities and automatically create fixes.
    
    This endpoint:
    * Scans the repository for vulnerable dependencies
    * Groups vulnerabilities by package (deduplication)
    * Creates JIRA tickets for each vulnerable package
    * Creates GitHub PRs to update dependencies to safe versions
    * Adds comments to JIRA tickets with PR links
    
    **Note**: This is an asynchronous operation. Use the returned `job_id` to track progress via `/api/v1/jobs/{job_id}`.
    """,
    response_description="Job information with status URL",
)
async def scan_and_fix(
    request: ScanAndFixRequest = Body(
        ...,
        examples={
            "default": {
                "summary": "Scan and Fix Example",
                "description": "Example payload for scanning and automatically creating fixes",
                "value": {
                    "repo_url": "https://github.com/owner/repository",
                    "github_pat": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                    "jira_server_url": "https://jira-testconfig.com",
                    "jira_pat": "ATATTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                    "jira_project_id": "RCM",
                    "jira_assignee_id": "I578056",
                    "jira_reporter_id": "I578056",
                    "jira_custom_fields": {
                        "components": [{"name": "CANDIDATE"}],
                        "versions": [{"name": "1H2026.1 (2511 SalesDemo)"}],
                        "customfield_43740": {"value": "RCM Gravity"},
                        "customfield_21441": {"value": "No customer impact"},
                        "customfield_10847": {"value": "New"},
                        "customfield_43758": [{"value": "BizX"}],
                        "customfield_43867": {"value": "No"},
                        "customfield_25541": {"value": "{urgency}"}
                    },
                    "assignee": "I578056",
                    "dry_run": False
                }
            }
        }
    ),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    sync: bool = Query(False, description="Process synchronously"),
):
    """
    Scan repository and automatically create JIRA issues and GitHub PRs
    """
    logger.info(f"Scan-and-fix request received for repository: {request.repo_url}")
    
    if sync:
        # Synchronous processing
        try:
            # Step 1: Call Scanner Service
            scan_result = await call_scanner_service(str(request.repo_url), request.github_pat)
            
            # Step 2: Call Integration Service
            integration_result = await call_integration_service(
                vulnerabilities=scan_result.vulnerabilities,
                repo_url=str(request.repo_url),
                github_pat=request.github_pat,
                jira_server_url=str(request.jira_server_url),
                jira_pat=request.jira_pat,
                jira_project_id=request.jira_project_id,
                jira_assignee_id=request.jira_assignee_id,
                jira_reporter_id=request.jira_reporter_id,
                jira_custom_fields=request.jira_custom_fields,
                dry_run=request.dry_run or False,
            )
            
            # Aggregate results
            results = []
            for vuln in scan_result.vulnerabilities:
                matching_result = next(
                    (r for r in integration_result.get("results", []) if r["package_name"] == vuln.package_name),
                    None,
                )
                if matching_result:
                    results.append({
                        "package_name": vuln.package_name,
                        "severity": vuln.severity,
                        "cve": vuln.cve,
                        "jira_ticket": matching_result.get("jira_ticket"),
                        "pull_request_url": matching_result.get("pull_request_url"),
                        "status": matching_result.get("status", "fixed"),
                    })
            
            return ScanAndFixResponse(
                repository=scan_result.repository,
                scan_time=scan_result.scan_time,
                status="completed",
                total_found=len(scan_result.vulnerabilities),
                total_processed=len(results),
                total_skipped=len(scan_result.vulnerabilities) - len(results),
                processing_time="0s",  # Calculate actual time if needed
                vulnerabilities=results,
            )
        except ServiceException:
            raise
        except Exception as e:
            logger.error(f"Unexpected error in scan-and-fix: {e}", exc_info=True)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to process scan-and-fix: {str(e)}",
            )
    else:
        # Asynchronous processing
        job_id = f"job-{uuid4()}"
        
        # Store job metadata
        if redis_client:
            await redis_client.hset(
                job_id,
                mapping={
                    "status": "pending",
                    "repo_url": str(request.repo_url),
                    "created_at": datetime.now().isoformat(),
                    "request": str(request.dict()),
                },
            )
            await redis_client.expire(job_id, 86400 * 7)  # 7 days
        
        # Start background task
        background_tasks.add_task(process_scan_and_fix_job, job_id, request)
        
        return ScanAndFixResponse(
            job_id=job_id,
            message=f"Scan and fix job started. Use /api/v1/jobs/{job_id} to check status",
            status="pending",
            status_url=f"/api/v1/jobs/{job_id}",
        )


@app.get(
    "/api/v1/jobs/{job_id}",
    response_model=JobStatusResponse,
    tags=["Jobs"],
    summary="Get job status",
    description="Get the current status and results of a scan-and-fix job",
    response_description="Job status and results",
)
async def get_job_status(job_id: str):
    """
    Get status and results of an async scan-and-fix job
    """
    if not redis_client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Redis not available",
        )
    
    job_data = await redis_client.hgetall(job_id)
    
    if not job_data:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job {job_id} not found",
        )
    
    result = None
    if job_data.get("result"):
        import json
        try:
            result = json.loads(job_data["result"])
        except:
            result = {"raw": job_data["result"]}
    
    return JobStatusResponse(
        id=job_id,
        status=job_data.get("status", "unknown"),
        repo_url=job_data.get("repo_url", ""),
        created_at=job_data.get("created_at"),
        started_at=job_data.get("started_at"),
        completed_at=job_data.get("completed_at"),
        result=result,
    )


@app.get(
    "/api/v1/jobs",
    response_model=JobsListResponse,
    tags=["Jobs"],
    summary="List all jobs",
    description="List all scan-and-fix jobs with pagination support",
    response_description="List of jobs with pagination info",
)
async def list_jobs(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    status_filter: Optional[str] = Query(None, alias="status"),
    repo_url: Optional[str] = Query(None),
):
    """
    List all jobs with pagination and filtering
    """
    if not redis_client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Redis not available",
        )
    
    # Get all job keys (this is simplified - in production, use sorted sets)
    all_keys = await redis_client.keys("job-*")
    
    # Filter jobs
    jobs = []
    for key in all_keys:
        job_data = await redis_client.hgetall(key)
        if status_filter and job_data.get("status") != status_filter:
            continue
        if repo_url and job_data.get("repo_url") != repo_url:
            continue
        
        jobs.append({
            "id": key,
            "repo_url": job_data.get("repo_url", ""),
            "status": job_data.get("status", "unknown"),
            "created_at": job_data.get("created_at"),
            "completed_at": job_data.get("completed_at"),
        })
    
    # Sort by created_at descending
    jobs.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    
    # Paginate
    total = len(jobs)
    start = (page - 1) * limit
    end = start + limit
    paginated_jobs = jobs[start:end]
    
    return JobsListResponse(
        jobs=paginated_jobs,
        pagination=PaginationInfo(
            page=page,
            limit=limit,
            total=total,
            total_pages=(total + limit - 1) // limit,
        ),
    )


@app.delete(
    "/api/v1/jobs/{job_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["Jobs"],
    summary="Delete a job",
    description="Delete a scan-and-fix job and its associated data",
)
async def delete_job(job_id: str):
    """
    Cancel/delete a job
    """
    if not redis_client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Redis not available",
        )
    
    deleted = await redis_client.delete(job_id)
    
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job {job_id} not found",
        )


@app.get(
    "/health",
    response_model=ServiceHealthResponse,
    tags=["Health"],
    summary="Health check",
    description="Check if the service is healthy and running",
    response_description="Service health status",
)
async def health_check():
    """
    Health check endpoint
    """
    ist_time = datetime.now().astimezone()
    return ServiceHealthResponse(
        status="healthy",
        version="1.0.0",
        timestamp=ist_time.isoformat(),
    )


@app.get(
    "/status",
    response_model=ServiceStatusResponse,
    tags=["Health"],
    summary="Service status",
    description="Get detailed service status including uptime and dependencies",
    response_description="Detailed service status",
)
async def service_status():
    """
    Service status endpoint with dependency health
    """
    uptime_seconds = int(time.time() - start_time)
    uptime_str = f"{uptime_seconds // 3600}h{(uptime_seconds % 3600) // 60}m{uptime_seconds % 60}s"
    
    # Check scanner service health
    scanner_health = "unknown"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{scanner_service_url}/health")
            if response.status_code == 200:
                scanner_health = "healthy"
            else:
                scanner_health = "unhealthy"
    except:
        scanner_health = "unhealthy"
    
    # Check integration service health
    integration_health = "unknown"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{integration_service_url}/health")
            if response.status_code == 200:
                integration_health = "healthy"
            else:
                integration_health = "unhealthy"
    except:
        integration_health = "unhealthy"
    
    return ServiceStatusResponse(
        service="auth-service",
        status="running",
        version="1.0.0",
        uptime=uptime_str,
        services={
            "scanner": scanner_health,
            "integration": integration_health,
        },
    )


if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        log_config=None,  # Use our custom logging
    )

