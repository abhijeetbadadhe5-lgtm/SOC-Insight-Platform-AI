from datetime import datetime, timezone, timedelta
from typing import Optional, Tuple


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_datetime(value) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    formats = [
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(str(value), fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def calculate_hours_between(start: datetime, end: datetime) -> float:
    if not start or not end:
        return 0.0
    delta = end - start
    return max(delta.total_seconds() / 3600, 0.0)


def calculate_mttd(detection_times: list) -> float:
    if not detection_times:
        return 0.0
    return sum(detection_times) / len(detection_times)


def calculate_mttr(resolution_times: list) -> float:
    if not resolution_times:
        return 0.0
    return sum(resolution_times) / len(resolution_times)


def format_datetime(dt: Optional[datetime], fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    if not dt:
        return "N/A"
    return dt.strftime(fmt)


def format_duration_hours(hours: float) -> str:
    if hours < 1:
        return f"{int(hours * 60)}m"
    if hours < 24:
        return f"{hours:.1f}h"
    days = hours / 24
    return f"{days:.1f}d"


def get_date_range_for_period(period: str) -> Tuple[datetime, datetime]:
    now = utc_now()
    periods = {
        "7d":  timedelta(days=7),
        "30d": timedelta(days=30),
        "90d": timedelta(days=90),
        "180d": timedelta(days=180),
        "365d": timedelta(days=365),
    }
    delta = periods.get(period, timedelta(days=30))
    return now - delta, now


def get_quarter_date_range(year: int, quarter: int) -> Tuple[datetime, datetime]:
    start_month = (quarter - 1) * 3 + 1
    start = datetime(year, start_month, 1, tzinfo=timezone.utc)
    end_month = start_month + 3
    if end_month > 12:
        end = datetime(year + 1, 1, 1, tzinfo=timezone.utc)
    else:
        end = datetime(year, end_month, 1, tzinfo=timezone.utc)
    return start, end


def get_half_year_date_range(year: int, half: int) -> Tuple[datetime, datetime]:
    if half == 1:
        start = datetime(year, 1, 1, tzinfo=timezone.utc)
        end = datetime(year, 7, 1, tzinfo=timezone.utc)
    else:
        start = datetime(year, 7, 1, tzinfo=timezone.utc)
        end = datetime(year + 1, 1, 1, tzinfo=timezone.utc)
    return start, end