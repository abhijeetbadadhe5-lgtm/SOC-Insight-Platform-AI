from fastapi import Request, status
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from jose import JWTError
import logging

logger = logging.getLogger("soc_insight_ai.exceptions")


class SOCInsightException(Exception):
    def __init__(self, message: str, status_code: int = status.HTTP_400_BAD_REQUEST, details: dict = None):
        self.message = message
        self.status_code = status_code
        self.details = details or {}
        super().__init__(self.message)


class ResourceNotFoundException(SOCInsightException):
    def __init__(self, resource_type: str, resource_id: str):
        message = f"{resource_type} with identifier '{resource_id}' was not found"
        super().__init__(message, status_code=status.HTTP_404_NOT_FOUND, details={"resource_type": resource_type, "resource_id": resource_id})


class DuplicateResourceException(SOCInsightException):
    def __init__(self, resource_type: str, identifier: str):
        message = f"{resource_type} with identifier '{identifier}' already exists"
        super().__init__(message, status_code=status.HTTP_409_CONFLICT, details={"resource_type": resource_type, "identifier": identifier})


class InsufficientPermissionsException(SOCInsightException):
    def __init__(self, required_permission: str):
        message = f"Insufficient permissions. Required: '{required_permission}'"
        super().__init__(message, status_code=status.HTTP_403_FORBIDDEN, details={"required_permission": required_permission})


class InvalidFileFormatException(SOCInsightException):
    def __init__(self, file_extension: str, allowed_extensions: list):
        message = f"File format '{file_extension}' is not supported"
        super().__init__(message, status_code=status.HTTP_400_BAD_REQUEST, details={"file_extension": file_extension, "allowed_extensions": allowed_extensions})


class FileTooLargeException(SOCInsightException):
    def __init__(self, file_size_mb: float, max_size_mb: float):
        message = f"File size {file_size_mb}MB exceeds maximum allowed size of {max_size_mb}MB"
        super().__init__(message, status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, details={"file_size_mb": file_size_mb, "max_size_mb": max_size_mb})


class ParsingException(SOCInsightException):
    def __init__(self, filename: str, reason: str):
        message = f"Failed to parse file '{filename}': {reason}"
        super().__init__(message, status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, details={"filename": filename, "reason": reason})


class ReportGenerationException(SOCInsightException):
    def __init__(self, report_type: str, reason: str):
        message = f"Failed to generate {report_type} report: {reason}"
        super().__init__(message, status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, details={"report_type": report_type, "reason": reason})


class AIServiceException(SOCInsightException):
    def __init__(self, service_name: str, reason: str):
        message = f"AI service '{service_name}' encountered an error: {reason}"
        super().__init__(message, status_code=status.HTTP_503_SERVICE_UNAVAILABLE, details={"service_name": service_name, "reason": reason})


class AccountLockedException(SOCInsightException):
    def __init__(self, username: str):
        message = f"Account '{username}' is locked due to multiple failed login attempts"
        super().__init__(message, status_code=status.HTTP_403_FORBIDDEN, details={"username": username})


class InvalidDateRangeException(SOCInsightException):
    def __init__(self, reason: str):
        message = f"Invalid date range: {reason}"
        super().__init__(message, status_code=status.HTTP_400_BAD_REQUEST, details={"reason": reason})


class RateLimitExceededException(SOCInsightException):
    def __init__(self, retry_after_seconds: int):
        message = f"Rate limit exceeded. Please retry after {retry_after_seconds} seconds"
        super().__init__(message, status_code=status.HTTP_429_TOO_MANY_REQUESTS, details={"retry_after_seconds": retry_after_seconds})


async def soc_insight_exception_handler(request: Request, exc: SOCInsightException) -> JSONResponse:
    logger.warning(f"SOCInsightException on {request.url.path}: {exc.message}")
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "success": False,
            "error": exc.message,
            "details": exc.details,
            "path": str(request.url.path),
        },
    )


async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = []
    for error in exc.errors():
        field = " -> ".join(str(loc) for loc in error.get("loc", []) if loc != "body")
        errors.append({
            "field": field,
            "message": error.get("msg", "Invalid value"),
            "type": error.get("type", "validation_error"),
        })

    logger.warning(f"Validation error on {request.url.path}: {errors}")

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "success": False,
            "error": "Request validation failed",
            "validation_errors": errors,
            "path": str(request.url.path),
        },
    )


async def integrity_error_handler(request: Request, exc: IntegrityError) -> JSONResponse:
    logger.error(f"Database integrity error on {request.url.path}: {exc}")
    error_message = "A database constraint was violated"
    error_str = str(exc.orig).lower() if exc.orig else ""

    if "unique" in error_str or "duplicate" in error_str:
        error_message = "A record with this identifier already exists"
        status_code = status.HTTP_409_CONFLICT
    elif "foreign key" in error_str:
        error_message = "Referenced record does not exist"
        status_code = status.HTTP_400_BAD_REQUEST
    elif "not null" in error_str:
        error_message = "A required field is missing"
        status_code = status.HTTP_400_BAD_REQUEST
    else:
        status_code = status.HTTP_400_BAD_REQUEST

    return JSONResponse(
        status_code=status_code,
        content={
            "success": False,
            "error": error_message,
            "path": str(request.url.path),
        },
    )


async def operational_error_handler(request: Request, exc: OperationalError) -> JSONResponse:
    logger.error(f"Database operational error on {request.url.path}: {exc}")
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={
            "success": False,
            "error": "Database is temporarily unavailable. Please try again shortly.",
            "path": str(request.url.path),
        },
    )


async def sqlalchemy_exception_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    logger.error(f"Database error on {request.url.path}: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "success": False,
            "error": "A database error occurred while processing your request",
            "path": str(request.url.path),
        },
    )


async def jwt_exception_handler(request: Request, exc: JWTError) -> JSONResponse:
    logger.warning(f"JWT error on {request.url.path}: {exc}")
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={
            "success": False,
            "error": "Invalid or expired authentication token",
            "path": str(request.url.path),
        },
        headers={"WWW-Authenticate": "Bearer"},
    )


def register_exception_handlers(app) -> None:
    app.add_exception_handler(SOCInsightException, soc_insight_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(IntegrityError, integrity_error_handler)
    app.add_exception_handler(OperationalError, operational_error_handler)
    app.add_exception_handler(SQLAlchemyError, sqlalchemy_exception_handler)
    app.add_exception_handler(JWTError, jwt_exception_handler)