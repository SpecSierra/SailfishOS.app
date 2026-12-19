import json
import os
import uuid
import fcntl
import tempfile
import logging
import unicodedata
from datetime import datetime
from flask_login import UserMixin
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import current_app


def _normalize_for_sort(text):
    """
    Normalize a string for locale-aware sorting.
    Removes diacritics/accents so that 'Ö' sorts as 'O', 'Č' sorts as 'C', etc.
    """
    if not text:
        return ''
    normalized = unicodedata.normalize('NFD', text)
    stripped = ''.join(c for c in normalized if unicodedata.category(c) != 'Mn')
    return stripped.lower()

# Configure module logger for database operations
db_logger = logging.getLogger('sailfishos.db')

ph = PasswordHasher()

# Input validation constants
MAX_USERNAME_LENGTH = 50
MAX_EMAIL_LENGTH = 255
MAX_APP_NAME_LENGTH = 100
MAX_PACKAGE_NAME_LENGTH = 150
MAX_DESCRIPTION_LENGTH = 500
MAX_URL_LENGTH = 500
MAX_CATEGORY_NAME_LENGTH = 50
MAX_NOTES_LENGTH = 2000


def validate_string_length(value, max_length, field_name):
    """Validate string length and truncate if necessary."""
    if value is None:
        return value
    if not isinstance(value, str):
        value = str(value)
    if len(value) > max_length:
        # Log warning but don't fail - truncate instead
        import logging
        logging.getLogger(__name__).warning(
            f'{field_name} exceeded max length ({len(value)} > {max_length}), truncating'
        )
        return value[:max_length]
    return value


def sanitize_app_data(app_data):
    """Sanitize and validate app data before saving."""
    if not isinstance(app_data, dict):
        raise ValueError("App data must be a dictionary")

    sanitized = dict(app_data)

    # Validate and truncate string fields
    if 'android_name' in sanitized:
        sanitized['android_name'] = validate_string_length(
            sanitized['android_name'], MAX_APP_NAME_LENGTH, 'android_name'
        )
    if 'android_package' in sanitized:
        sanitized['android_package'] = validate_string_length(
            sanitized['android_package'], MAX_PACKAGE_NAME_LENGTH, 'android_package'
        )
    if 'android_description' in sanitized:
        sanitized['android_description'] = validate_string_length(
            sanitized['android_description'], MAX_DESCRIPTION_LENGTH, 'android_description'
        )
    if 'android_icon_url' in sanitized:
        sanitized['android_icon_url'] = validate_string_length(
            sanitized['android_icon_url'], MAX_URL_LENGTH, 'android_icon_url'
        )
    if 'native_name' in sanitized:
        sanitized['native_name'] = validate_string_length(
            sanitized['native_name'], MAX_APP_NAME_LENGTH, 'native_name'
        )
    if 'native_store_url' in sanitized:
        sanitized['native_store_url'] = validate_string_length(
            sanitized['native_store_url'], MAX_URL_LENGTH, 'native_store_url'
        )

    return sanitized


def sanitize_report_data(report_data):
    """Sanitize and validate report data before saving."""
    if not isinstance(report_data, dict):
        raise ValueError("Report data must be a dictionary")

    sanitized = dict(report_data)

    # Validate and truncate string fields
    if 'reporter_name' in sanitized:
        sanitized['reporter_name'] = validate_string_length(
            sanitized['reporter_name'], MAX_USERNAME_LENGTH, 'reporter_name'
        )
    if 'notes' in sanitized:
        sanitized['notes'] = validate_string_length(
            sanitized['notes'], MAX_NOTES_LENGTH, 'notes'
        )
    if 'app_version' in sanitized:
        sanitized['app_version'] = validate_string_length(
            sanitized['app_version'], 50, 'app_version'
        )
    if 'device' in sanitized:
        sanitized['device'] = validate_string_length(
            sanitized['device'], 100, 'device'
        )
    if 'sailfish_version' in sanitized:
        sanitized['sailfish_version'] = validate_string_length(
            sanitized['sailfish_version'], 50, 'sailfish_version'
        )

    return sanitized


class FileLock:
    """Context manager for file locking to prevent race conditions."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.lock_path = filepath + '.lock'
        self.lock_file = None

    def __enter__(self):
        # Create lock file if it doesn't exist
        self.lock_file = open(self.lock_path, 'w')
        # Acquire exclusive lock (blocks until available)
        fcntl.flock(self.lock_file.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # Release lock
        fcntl.flock(self.lock_file.fileno(), fcntl.LOCK_UN)
        self.lock_file.close()
        return False


class User(UserMixin):
    def __init__(self, id, username, email, password_hash, role='user', is_banned=False,
                 totp_secret=None, totp_enabled=False, created_at=None):
        self.id = id
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.role = role
        self.is_banned = is_banned
        self.totp_secret = totp_secret
        self.totp_enabled = totp_enabled
        # ISO-8601 signup timestamp. None means the account predates trust
        # tracking and is treated as grandfathered (top trust level).
        self.created_at = created_at

    def check_password(self, password):
        try:
            ph.verify(self.password_hash, password)
            return True
        except VerifyMismatchError:
            return False

    @staticmethod
    def hash_password(password):
        return ph.hash(password)

    def has_permission(self, permission):
        """Check if user has a specific permission."""
        from app.permissions import check_permission
        return check_permission(self, permission)

    def has_any_permission(self, *permissions):
        """Check if user has any of the specified permissions."""
        from app.permissions import check_permission
        return any(check_permission(self, p) for p in permissions)

    def has_all_permissions(self, *permissions):
        """Check if user has all specified permissions."""
        from app.permissions import check_permission
        return all(check_permission(self, p) for p in permissions)

    @property
    def is_admin(self):
        """Check if user is an admin."""
        return self.role == 'admin'

    @property
    def is_moderator(self):
        """Check if user is a moderator or higher."""
        return self.role in ('admin', 'moderator')

    @property
    def role_level(self):
        """Get the numeric level for this user's role."""
        from app.permissions import get_role_level
        return get_role_level(self.role)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'password_hash': self.password_hash,
            'role': self.role,
            'is_banned': self.is_banned,
            'totp_secret': self.totp_secret,
            'totp_enabled': self.totp_enabled,
            'created_at': self.created_at
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            id=data['id'],
            username=data['username'],
            email=data['email'],
            password_hash=data['password_hash'],
            role=data.get('role', 'user'),
            is_banned=data.get('is_banned', False),
            totp_secret=data.get('totp_secret'),
            totp_enabled=data.get('totp_enabled', False),
            # Missing on legacy accounts -> grandfathered to top trust level
            created_at=data.get('created_at')
        )


class DataManager:
    @staticmethod
    def _get_path(filename):
        return os.path.join(current_app.config['DATA_DIR'], filename)

    @staticmethod
    def _load_json(filepath):
        """Load JSON data from file with file locking to prevent race conditions."""
        if not os.path.exists(filepath):
            db_logger.debug(f'File not found, returning empty dict: {os.path.basename(filepath)}')
            return {}
        try:
            with FileLock(filepath):
                with open(filepath, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    db_logger.debug(f'Loaded data from: {os.path.basename(filepath)}')
                    return data
        except json.JSONDecodeError as e:
            db_logger.error(f'JSON decode error in {os.path.basename(filepath)}: {e}')
            raise
        except Exception as e:
            db_logger.error(f'Error loading {os.path.basename(filepath)}: {e}')
            raise

    @staticmethod
    def _save_json(filepath, data):
        """Save JSON data to file with atomic write and file locking."""
        # Get directory for temp file
        dir_path = os.path.dirname(filepath)
        filename = os.path.basename(filepath)

        # Log the operation
        record_count = 0
        if isinstance(data, dict):
            for key in ['apps', 'categories', 'reports', 'users', 'logs']:
                if key in data and isinstance(data[key], list):
                    record_count = len(data[key])
                    break

        with FileLock(filepath):
            # Write to temp file first (atomic write pattern)
            fd, temp_path = tempfile.mkstemp(dir=dir_path, suffix='.tmp')
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                # Atomic rename (on POSIX systems)
                os.replace(temp_path, filepath)
                db_logger.info(f'Saved {record_count} records to: {filename}')
            except Exception as e:
                db_logger.error(f'Error saving to {filename}: {e}')
                # Clean up temp file on error
                if os.path.exists(temp_path):
                    os.unlink(temp_path)
                raise

    @classmethod
    def get_apps(cls):
        data = cls._load_json(current_app.config['APPS_JSON'])
        return data.get('apps', [])

    @classmethod
    def get_app_by_id(cls, app_id):
        apps = cls.get_apps()
        for app in apps:
            if app['id'] == app_id:
                return app
        return None

    @classmethod
    def save_apps(cls, apps):
        cls._save_json(current_app.config['APPS_JSON'], {'apps': apps})

    @classmethod
    def get_app_by_package(cls, package_name):
        apps = cls.get_apps()
        for app in apps:
            if app.get('android_package', '').lower() == package_name.lower():
                return app
        return None

    @classmethod
    def add_app(cls, app_data):
        apps = cls.get_apps()
        # Sanitize input data
        app_data = sanitize_app_data(app_data)
        app_data['id'] = str(uuid.uuid4())
        app_data['created_at'] = datetime.utcnow().isoformat()
        app_data['updated_at'] = datetime.utcnow().isoformat()
        apps.append(app_data)
        cls.save_apps(apps)
        return app_data

    @classmethod
    def update_app(cls, app_id, app_data):
        apps = cls.get_apps()
        # Sanitize input data
        app_data = sanitize_app_data(app_data)
        for i, app in enumerate(apps):
            if app['id'] == app_id:
                app_data['id'] = app_id
                app_data['created_at'] = app.get('created_at', datetime.utcnow().isoformat())
                app_data['updated_at'] = datetime.utcnow().isoformat()
                apps[i] = app_data
                cls.save_apps(apps)
                return app_data
        return None

    @classmethod
    def delete_app(cls, app_id):
        apps = cls.get_apps()
        apps = [app for app in apps if app['id'] != app_id]
        cls.save_apps(apps)

    @classmethod
    def add_native_app_to_app(cls, app_id, name, store_url=''):
        """
        Add a community-suggested native app (with an optional store link) to
        an app entry.

        De-duplicates by name (case-insensitive). If the app has no native app
        yet, the suggestion becomes its primary native app; otherwise it is
        appended to additional_native_apps. Returns True if added, False if the
        app was not found or the name already exists.
        """
        name = (name or '').strip()
        if not name:
            return False
        name = name[:MAX_APP_NAME_LENGTH]
        store_url = (store_url or '').strip()[:MAX_URL_LENGTH]

        apps = cls.get_apps()
        for i, app in enumerate(apps):
            if app['id'] != app_id:
                continue

            # Collect existing native app names for de-duplication
            existing = []
            if app.get('native_name'):
                existing.append(app['native_name'].strip().lower())
            for na in app.get('additional_native_apps', []) or []:
                if isinstance(na, dict) and na.get('name'):
                    existing.append(na['name'].strip().lower())
            if name.lower() in existing:
                return False

            if not app.get('native_exists') and not app.get('native_name'):
                # First native app -> becomes the primary one
                app['native_exists'] = True
                app['native_name'] = name
                app['native_store_url'] = store_url
                app['native_rating'] = 'none'
            else:
                app.setdefault('additional_native_apps', [])
                app['additional_native_apps'].append({
                    'name': name,
                    'store_url': store_url,
                    'rating': 'none',
                })
                app['native_exists'] = True

            app['updated_at'] = datetime.utcnow().isoformat()
            apps[i] = app
            cls.save_apps(apps)
            return True
        return False

    @classmethod
    def get_categories(cls):
        data = cls._load_json(current_app.config['CATEGORIES_JSON'])
        return data.get('categories', [])

    @classmethod
    def save_categories(cls, categories):
        cls._save_json(current_app.config['CATEGORIES_JSON'], {'categories': categories})

    @classmethod
    def get_users(cls):
        data = cls._load_json(current_app.config['USERS_JSON'])
        return [User.from_dict(u) for u in data.get('users', [])]

    @classmethod
    def get_user_by_id(cls, user_id):
        users = cls.get_users()
        for user in users:
            if user.id == user_id:
                return user
        return None

    @classmethod
    def get_user_by_username(cls, username):
        users = cls.get_users()
        for user in users:
            if user.username == username:
                return user
        return None

    @classmethod
    def save_users(cls, users):
        data = {'users': [u.to_dict() for u in users]}
        cls._save_json(current_app.config['USERS_JSON'], data)

    @classmethod
    def get_user_by_email(cls, email):
        users = cls.get_users()
        for user in users:
            if user.email.lower() == email.lower():
                return user
        return None

    @classmethod
    def create_user(cls, username, email, password, role='user'):
        users = cls.get_users()
        user = User(
            id=str(uuid.uuid4()),
            username=username,
            email=email,
            password_hash=User.hash_password(password),
            role=role,
            is_banned=False,
            created_at=datetime.utcnow().isoformat()
        )
        users.append(user)
        cls.save_users(users)
        return user

    @classmethod
    def update_user(cls, user_id, **kwargs):
        users = cls.get_users()
        for i, user in enumerate(users):
            if user.id == user_id:
                if 'role' in kwargs:
                    user.role = kwargs['role']
                if 'is_banned' in kwargs:
                    user.is_banned = kwargs['is_banned']
                if 'email' in kwargs:
                    user.email = kwargs['email']
                if 'totp_secret' in kwargs:
                    user.totp_secret = kwargs['totp_secret']
                if 'totp_enabled' in kwargs:
                    user.totp_enabled = kwargs['totp_enabled']
                users[i] = user
                cls.save_users(users)
                return user
        return None

    @classmethod
    def update_user_password(cls, user_id, new_password_hash):
        """Update a user's password hash."""
        users = cls.get_users()
        for i, user in enumerate(users):
            if user.id == user_id:
                user.password_hash = new_password_hash
                users[i] = user
                cls.save_users(users)
                return True
        return False

    @classmethod
    def get_reports_for_user(cls, user_id):
        reports = cls.get_reports()
        return [r for r in reports if r.get('user_id') == user_id]

    @classmethod
    def get_app_rating_from_reports(cls, app_id, reports=None):
        """Calculate average rating from community reports."""
        if reports is None:
            reports = cls.get_reports_for_app(app_id)
        if not reports:
            return 0, 0  # rating, count

        ratings = [r.get('rating', 0) for r in reports if r.get('rating', 0) > 0]
        if not ratings:
            return 0, len(reports)

        avg = sum(ratings) / len(ratings)
        return round(avg, 1), len(reports)

    @classmethod
    def get_app_status_from_reports(cls, app_id, reports=None):
        """Determine android support status from community reports (legacy)."""
        if reports is None:
            reports = cls.get_reports_for_app(app_id)
        if not reports:
            return None

        # Count statuses
        status_counts = {'yes': 0, 'partial': 0, 'no': 0, 'unknown': 0}
        for r in reports:
            # Support both old and new field names
            status = r.get('works') or r.get('android_support_works', 'unknown')
            if status in status_counts:
                status_counts[status] += 1

        # Return the most common status (excluding unknown)
        known_statuses = {k: v for k, v in status_counts.items() if k != 'unknown' and v > 0}
        if not known_statuses:
            return None

        return max(known_statuses, key=known_statuses.get)

    @classmethod
    def get_app_ratings_by_platform(cls, app_id, reports=None):
        """
        Calculate compatibility ratings from community reports grouped by platform.
        Returns dict with 'android', 'native', 'browser' keys, each containing:
        - status: 'yes', 'partial', 'no', or None
        - count: number of reports
        - works_count: breakdown of yes/partial/no counts
        """
        if reports is None:
            reports = cls.get_reports_for_app(app_id)

        result = {
            'android': {'status': None, 'count': 0, 'works_count': {'yes': 0, 'partial': 0, 'no': 0}},
            'native': {'status': None, 'count': 0, 'works_count': {'yes': 0, 'partial': 0, 'no': 0}},
            'browser': {'status': None, 'count': 0, 'works_count': {'yes': 0, 'partial': 0, 'no': 0}},
        }

        if not reports:
            return result

        for r in reports:
            platform = r.get('platform')
            # Handle legacy reports without platform field
            if not platform:
                # Old reports were for Android support
                if r.get('android_support_works'):
                    platform = 'android'
                elif r.get('browser_works'):
                    platform = 'browser'
                else:
                    continue

            if platform not in result:
                continue

            # Get works status (support both old and new field names)
            works = r.get('works') or r.get('android_support_works') or r.get('browser_works')
            if works in ['yes', 'partial', 'no']:
                result[platform]['count'] += 1
                result[platform]['works_count'][works] += 1

        # Calculate the overall status for each platform (most common response)
        for platform in result:
            counts = result[platform]['works_count']
            total = result[platform]['count']
            if total > 0:
                # Find the most common status
                max_status = max(counts, key=counts.get)
                if counts[max_status] > 0:
                    result[platform]['status'] = max_status

        return result

    @classmethod
    def delete_user(cls, user_id):
        users = cls.get_users()
        users = [u for u in users if u.id != user_id]
        cls.save_users(users)
        return True

    # Reports management
    @classmethod
    def get_reports(cls):
        data = cls._load_json(current_app.config['REPORTS_JSON'])
        return data.get('reports', [])

    @classmethod
    def get_reports_by_app(cls):
        """Load reports once and group them by app_id."""
        grouped = {}
        for r in cls.get_reports():
            grouped.setdefault(r.get('app_id'), []).append(r)
        return grouped

    @classmethod
    def get_reports_for_app(cls, app_id):
        reports = cls.get_reports()
        return [r for r in reports if r.get('app_id') == app_id]

    @classmethod
    def get_reports_for_app_desc(cls, app_id):
        reports = cls.get_reports_for_app(app_id)
        return sorted(reports, key=lambda r: r.get('created_at', ''), reverse=True)

    @classmethod
    def save_reports(cls, reports):
        cls._save_json(current_app.config['REPORTS_JSON'], {'reports': reports})

    @classmethod
    def add_report(cls, report_data):
        reports = cls.get_reports()
        # Sanitize input data
        report_data = sanitize_report_data(report_data)
        report_data['id'] = str(uuid.uuid4())
        report_data['created_at'] = datetime.utcnow().isoformat()
        reports.append(report_data)
        cls.save_reports(reports)

        # Update app reports count
        app_id = report_data.get('app_id')
        if app_id:
            cls._increment_app_reports_count(app_id)

        return report_data

    @classmethod
    def _increment_app_reports_count(cls, app_id):
        apps = cls.get_apps()
        for i, app in enumerate(apps):
            if app['id'] == app_id:
                apps[i]['reports_count'] = app.get('reports_count', 0) + 1
                apps[i]['updated_at'] = datetime.utcnow().isoformat()
                cls.save_apps(apps)
                break

    @classmethod
    def _decrement_app_reports_count(cls, app_id):
        apps = cls.get_apps()
        for i, app in enumerate(apps):
            if app['id'] == app_id:
                current_count = app.get('reports_count', 0)
                apps[i]['reports_count'] = max(0, current_count - 1)
                apps[i]['updated_at'] = datetime.utcnow().isoformat()
                cls.save_apps(apps)
                break

    @classmethod
    def delete_report(cls, report_id):
        reports = cls.get_reports()
        report = next((r for r in reports if r.get('id') == report_id), None)
        if not report:
            return False

        reports = [r for r in reports if r.get('id') != report_id]
        cls.save_reports(reports)

        app_id = report.get('app_id')
        if app_id:
            cls._decrement_app_reports_count(app_id)

        return True

    @classmethod
    def delete_reports_by_user(cls, user_id):
        """
        Delete all reports submitted by a user (GDPR cascade deletion).
        Returns the count of deleted reports.
        """
        reports = cls.get_reports()
        user_reports = [r for r in reports if r.get('user_id') == user_id]
        deleted_count = len(user_reports)

        if deleted_count == 0:
            return 0

        # Track app_ids to update counts
        app_ids_to_update = {}
        for report in user_reports:
            app_id = report.get('app_id')
            if app_id:
                app_ids_to_update[app_id] = app_ids_to_update.get(app_id, 0) + 1

        # Remove user's reports
        remaining_reports = [r for r in reports if r.get('user_id') != user_id]
        cls.save_reports(remaining_reports)

        # Update app report counts
        if app_ids_to_update:
            apps = cls.get_apps()
            for i, app in enumerate(apps):
                if app['id'] in app_ids_to_update:
                    current_count = app.get('reports_count', 0)
                    apps[i]['reports_count'] = max(0, current_count - app_ids_to_update[app['id']])
                    apps[i]['updated_at'] = datetime.utcnow().isoformat()
            cls.save_apps(apps)

        return deleted_count

    # GDPR Data Export Methods
    @classmethod
    def export_user_data(cls, user_id):
        """
        Export all data associated with a user for GDPR compliance.
        Returns a dictionary containing all user data that can be downloaded.
        """
        user = cls.get_user_by_id(user_id)
        if not user:
            return None

        # Get user's reports
        user_reports = cls.get_reports_for_user(user_id)

        # Get apps data to include app names in reports
        apps = cls.get_apps()
        app_map = {app['id']: app.get('android_name', 'Unknown App') for app in apps}

        # Enrich reports with app names
        enriched_reports = []
        for report in user_reports:
            enriched_report = dict(report)
            enriched_report['app_name'] = app_map.get(report.get('app_id'), 'Unknown App')
            # Remove internal user_id from export
            enriched_report.pop('user_id', None)
            enriched_reports.append(enriched_report)

        export_data = {
            'export_date': datetime.utcnow().isoformat(),
            'export_format_version': '1.0',
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'role': user.role,
                'account_status': 'banned' if user.is_banned else 'active',
                'two_factor_enabled': user.totp_enabled,
                'created_at': user.created_at,
            },
            'reports': enriched_reports,
            'reports_count': len(enriched_reports),
        }

        return export_data

    @classmethod
    def get_users_paginated(cls, page=1, per_page=50, role_filter=None, status_filter=None):
        """
        Get users with pagination and filtering.
        Returns (users, total_count).
        """
        users = cls.get_users()

        # Apply role filter
        if role_filter and role_filter in ('user', 'moderator', 'admin'):
            users = [u for u in users if u.role == role_filter]

        # Apply status filter
        if status_filter == 'active':
            users = [u for u in users if not u.is_banned]
        elif status_filter == 'banned':
            users = [u for u in users if u.is_banned]

        total = len(users)

        # Apply pagination
        start = (page - 1) * per_page
        end = start + per_page
        paginated_users = users[start:end]

        return paginated_users, total

    @classmethod
    def get_reports_paginated(cls, page=1, per_page=50, user_id=None, search_query=None, app_map=None):
        """
        Get reports with pagination and optional user filter and search.
        Returns (reports, total_count).
        """
        reports = cls.get_reports()

        # Apply user filter
        if user_id:
            reports = [r for r in reports if r.get('user_id') == user_id]

        # Apply search filter
        if search_query:
            query = search_query.lower().strip()
            filtered = []
            for r in reports:
                # Search in reporter name
                if query in (r.get('reporter_name') or '').lower():
                    filtered.append(r)
                    continue
                # Search in notes
                if query in (r.get('notes') or '').lower():
                    filtered.append(r)
                    continue
                # Search in app name (if app_map provided)
                if app_map:
                    app = app_map.get(r.get('app_id'))
                    if app and query in (app.get('android_name') or '').lower():
                        filtered.append(r)
                        continue
                    if app and query in (app.get('android_package') or '').lower():
                        filtered.append(r)
                        continue
                # Search in device/version
                if query in (r.get('device') or '').lower():
                    filtered.append(r)
                    continue
                if query in (r.get('sailfish_version') or '').lower():
                    filtered.append(r)
                    continue
            reports = filtered

        # Sort by created_at descending
        reports = sorted(reports, key=lambda r: r.get('created_at', ''), reverse=True)

        total = len(reports)

        # Apply pagination
        start = (page - 1) * per_page
        end = start + per_page
        paginated_reports = reports[start:end]

        return paginated_reports, total

    @classmethod
    def get_apps_paginated(cls, page=1, per_page=50, category_filter=None, search_query=None):
        """
        Get apps with pagination and optional category filter and search.
        Returns (apps, total_count).
        """
        apps = cls.get_apps()

        # Apply search filter
        if search_query:
            query = search_query.lower().strip()
            apps = [a for a in apps if
                    query in (a.get('android_name') or '').lower() or
                    query in (a.get('android_package') or '').lower() or
                    query in (a.get('native_name') or '').lower()]

        # Apply category filter
        if category_filter:
            apps = [a for a in apps if a.get('category') == category_filter]

        # Sort alphabetically
        apps = sorted(apps, key=lambda a: _normalize_for_sort(a.get('android_name', '')))

        total = len(apps)

        # Apply pagination
        start = (page - 1) * per_page
        end = start + per_page
        paginated_apps = apps[start:end]

        return paginated_apps, total

    # Admin Backup Methods
    @classmethod
    def export_full_backup(cls):
        """
        Export all data for admin backup purposes.
        Returns a dictionary containing all system data.
        Sensitive data (password hashes, TOTP secrets) are excluded.
        """
        apps = cls.get_apps()
        categories = cls.get_categories()
        reports = cls.get_reports()
        users = cls.get_users()

        # Sanitize user data - remove sensitive fields
        safe_users = []
        for user in users:
            safe_users.append({
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'role': user.role,
                'is_banned': user.is_banned,
                'totp_enabled': user.totp_enabled,
                'created_at': user.created_at,
                # Exclude: password_hash, totp_secret
            })

        backup_data = {
            'backup_date': datetime.utcnow().isoformat(),
            'backup_format_version': '1.0',
            'statistics': {
                'apps_count': len(apps),
                'categories_count': len(categories),
                'reports_count': len(reports),
                'users_count': len(users),
            },
            'apps': apps,
            'categories': categories,
            'reports': reports,
            'users': safe_users,
        }

        return backup_data

    @classmethod
    def validate_rollback_data(cls, entity_type, old_data):
        """
        Validate that rollback data is safe to restore.
        Returns (is_valid, error_message).
        """
        if old_data is None:
            return False, "No data to restore"

        if not isinstance(old_data, dict):
            return False, "Invalid data format"

        if entity_type == 'app':
            # Validate required app fields
            required_fields = ['android_name']
            for field in required_fields:
                if field not in old_data:
                    return False, f"Missing required field: {field}"
            # Validate field lengths
            if len(old_data.get('android_name', '')) > 100:
                return False, "App name too long"
            if len(old_data.get('android_package', '')) > 150:
                return False, "Package name too long"

        elif entity_type == 'category':
            required_fields = ['name', 'slug']
            for field in required_fields:
                if field not in old_data:
                    return False, f"Missing required field: {field}"
            if len(old_data.get('name', '')) > 50:
                return False, "Category name too long"

        elif entity_type == 'report':
            required_fields = ['app_id']
            for field in required_fields:
                if field not in old_data:
                    return False, f"Missing required field: {field}"

        return True, None
