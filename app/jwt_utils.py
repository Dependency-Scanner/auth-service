"""JWT token utilities for internal service communication"""
import os
from datetime import datetime, timedelta
from typing import Optional

import jwt
from app.config import settings


def create_internal_jwt_token(
    repo_url: str,
    github_pat: str,
    jira_server_url: Optional[str] = None,
    jira_pat: Optional[str] = None,
    jira_project_id: Optional[str] = None,
    jira_assignee_id: Optional[str] = None,
    jira_reporter_id: Optional[str] = None,
) -> str:
    """
    Create JWT token for internal service-to-service communication
    
    Args:
        repo_url: Git repository URL
        github_pat: GitHub Personal Access Token
        jira_server_url: JIRA server URL (optional)
        jira_pat: JIRA Personal Access Token (optional)
        jira_project_id: JIRA project ID (optional)
        jira_assignee_id: JIRA assignee ID (optional)
        jira_reporter_id: JIRA reporter ID (optional)
    
    Returns:
        Encoded JWT token string
    """
    secret_key = os.getenv("JWT_SECRET_KEY", settings.jwt_secret_key)
    algorithm = os.getenv("JWT_ALGORITHM", settings.jwt_algorithm)
    expiration_hours = settings.jwt_expiration_hours
    
    now = datetime.utcnow()
    payload = {
        "iat": now,
        "exp": now + timedelta(hours=expiration_hours),
        "repo_url": repo_url,
        "github_pat": github_pat,
    }
    
    # Add JIRA claims if provided
    if jira_server_url:
        payload["jira_server_url"] = jira_server_url
    if jira_pat:
        payload["jira_pat"] = jira_pat
    if jira_project_id:
        payload["jira_project_id"] = jira_project_id
    if jira_assignee_id:
        payload["jira_assignee_id"] = jira_assignee_id
    if jira_reporter_id:
        payload["jira_reporter_id"] = jira_reporter_id
    
    token = jwt.encode(payload, secret_key, algorithm=algorithm)
    return token

