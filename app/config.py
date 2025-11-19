"""Configuration settings for Auth Service"""
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings"""
    
    jwt_secret_key: str
    jwt_algorithm: str = "HS256"
    jwt_expiration_hours: int = 24
    
    scanner_service_url: str = "http://scanner-service:8000"
    integration_service_url: str = "http://integration-service:8000"
    
    redis_url: str = "redis://localhost:6379"
    
    class Config:
        env_file = ".env"
        case_sensitive = False


settings = Settings()

