"""Logging configuration with IST timezone and Apache CLF format"""
import logging
import sys
from datetime import datetime
from logging import Formatter, StreamHandler

import pytz


class ISTFormatter(Formatter):
    """Custom formatter that uses IST timezone"""
    
    def formatTime(self, record, datefmt=None):
        """Format time in IST timezone"""
        ist = pytz.timezone("Asia/Kolkata")
        dt = datetime.fromtimestamp(record.created, ist)
        if datefmt:
            s = dt.strftime(datefmt)
        else:
            s = dt.strftime("%Y-%m-%d %H:%M:%S %z")
        return s


class ApacheCLFHandler(StreamHandler):
    """Handler that formats logs in Apache Combined Log Format"""
    
    def emit(self, record):
        """Emit log record in Apache CLF format"""
        try:
            ist = pytz.timezone("Asia/Kolkata")
            timestamp = datetime.fromtimestamp(record.created, ist).strftime(
                "%d/%b/%Y:%H:%M:%S %z"
            )
            
            # Apache CLF format: %h %l %u %t "%r" %>s %b
            # Simplified version for our use case
            log_line = (
                f'{record.remote_addr if hasattr(record, "remote_addr") else "-"} '
                f'{record.remote_user if hasattr(record, "remote_user") else "-"} '
                f'{record.auth_user if hasattr(record, "auth_user") else "-"} '
                f'[{timestamp}] '
                f'"{record.method if hasattr(record, "method") else "-"} '
                f'{record.path if hasattr(record, "path") else "-"} '
                f'{record.protocol if hasattr(record, "protocol") else "-"}" '
                f'{record.status_code if hasattr(record, "status_code") else "-"} '
                f'{record.content_length if hasattr(record, "content_length") else "-"}'
            )
            
            msg = self.format(record)
            stream = self.stream
            stream.write(log_line + "\n")
            stream.flush()
        except Exception:
            self.handleError(record)


def setup_logging() -> logging.Logger:
    """Setup logging with IST timezone and structured JSON format"""
    logger = logging.getLogger("auth-service")
    logger.setLevel(logging.INFO)
    
    # Remove existing handlers
    logger.handlers = []
    
    # Console handler with IST timezone
    console_handler = StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    
    # Use structured JSON format for application logs
    formatter = ISTFormatter(
        '{"timestamp": "%(asctime)s", "service": "auth-service", '
        '"level": "%(levelname)s", "message": "%(message)s", '
        '"module": "%(name)s", "function": "%(funcName)s", "line": %(lineno)d}'
    )
    console_handler.setFormatter(formatter)
    
    logger.addHandler(console_handler)
    
    return logger

