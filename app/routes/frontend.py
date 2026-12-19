from flask import Blueprint, render_template, request, flash, redirect, url_for, current_app, send_from_directory
from flask_login import current_user
from app import limiter
from app.models import DataManager
from app.forms import SearchForm, ReportSubmitForm, AppSubmitForm
from app.utils import fetch_and_update_app_info, verify_hcaptcha, normalize_for_sort
from app.search import search_apps
from app.logs import LogManager
from config import Config

frontend_bp = Blueprint('frontend', __name__)


@frontend_bp.route('/icons/<path:filename>')
@limiter.exempt
def serve_icon(filename):
    """Serve icons from the data/icons directory."""
    return send_from_directory(Config.ICONS_DIR, filename)


@frontend_bp.route('/')
def index():
    apps = DataManager.get_apps()
    categories = DataManager.get_categories()

    # CSRF disabled for search form: this is a GET request for filtering/searching
    # which is idempotent and doesn't modify state, so CSRF protection is not needed
    form = SearchForm(request.args, meta={'csrf': False})
    form.category.choices = [('', 'All Categories')] + [(c['slug'], c['name']) for c in categories]

    q = request.args.get('q', '').strip()
    category = request.args.get('category', '')
    status = request.args.get('status', '')
    country = request.args.get('country', '')

    category_map = {c['slug']: c for c in categories}

    filtered_apps = apps

    # Structured filters first (cheap), then relevance search on the remainder
    if category:
        filtered_apps = [
            app for app in filtered_apps
            if app.get('category') == category
        ]

    if country:
        filtered_apps = [
            app for app in filtered_apps
            if country in app.get('countries', []) or 'GLOBAL' in app.get('countries', [])
        ]

    if status:
        if status == 'native':
            filtered_apps = [
                app for app in filtered_apps
                if app.get('native_exists', False)
            ]

    # Full-text relevance search across name, package, native apps, category
    # and description (diacritic-insensitive, multi-word AND semantics)
    search_scores = {}
    if q:
        search_scores = search_apps(filtered_apps, q, category_map)
        filtered_apps = [app for app in filtered_apps if app['id'] in search_scores]

    # Sort apps. When searching, relevance dominates; otherwise fall back to
    # the default ordering: has native app, has rating, rating quality, name.
    # Load reports.json once instead of once per app
    reports_by_app = DataManager.get_reports_by_app()
    ratings_map = {}
    for app in filtered_apps:
        rating, count = DataManager.get_app_rating_from_reports(
            app['id'], reports_by_app.get(app['id'], []))
        ratings_map[app['id']] = {'rating': rating, 'count': count}

    def sort_key(app):
        rating_info = ratings_map.get(app['id'], {'rating': 0, 'count': 0})
        has_native = 1 if app.get('native_exists') else 0
        has_rating = 1 if rating_info['rating'] > 0 else 0
        rating_value = rating_info['rating'] or 0
        base = (-has_native, -has_rating, -rating_value, -rating_info['count'], normalize_for_sort(app.get('android_name', '')))
        if q:
            # Higher relevance first, then the usual tie-breakers
            return (-search_scores.get(app['id'], 0),) + base
        return base

    filtered_apps.sort(key=sort_key)

    page = request.args.get('page', 1, type=int)
    per_page = 20
    total = len(filtered_apps)
    total_pages = (total + per_page - 1) // per_page
    start = (page - 1) * per_page
    end = start + per_page
    paginated_apps = filtered_apps[start:end]

    # Calculate ratings from community reports for each app
    app_ratings = {}
    for app in paginated_apps:
        rating_info = ratings_map.get(app['id'])
        rating = rating_info['rating'] if rating_info else 0
        count = rating_info['count'] if rating_info else 0
        app_reports = reports_by_app.get(app['id'], [])
        community_status = DataManager.get_app_status_from_reports(app['id'], app_reports)
        platform_ratings = DataManager.get_app_ratings_by_platform(app['id'], app_reports)
        app_ratings[app['id']] = {
            'rating': rating,
            'count': count,
            'status': community_status,
            'platforms': platform_ratings
        }

    return render_template(
        'frontend/index.html',
        apps=paginated_apps,
        categories=categories,
        category_map=category_map,
        form=form,
        page=page,
        total_pages=total_pages,
        total=total,
        app_ratings=app_ratings
    )


@frontend_bp.route('/app/<app_id>', methods=['GET', 'POST'])
@limiter.limit("20 per hour", methods=["POST"])  # Rate limit report submissions
def app_detail(app_id):
    app = DataManager.get_app_by_id(app_id)
    categories = DataManager.get_categories()
    category_map = {c['slug']: c for c in categories}

    if not app:
        return render_template('frontend/404.html'), 404

    form = ReportSubmitForm()
    native_app_choices = [('', '-- Select native app --')]
    native_names = []
    if app.get('native_exists') and app.get('native_name'):
        native_names.append(app.get('native_name'))
    for native_app in app.get('additional_native_apps', []):
        name = native_app.get('name')
        if name:
            native_names.append(name)
    for name in native_names:
        if name not in [choice[0] for choice in native_app_choices]:
            native_app_choices.append((name, name))
    native_app_choices.append(('custom', 'Custom...'))
    form.native_app.choices = native_app_choices
    reports = DataManager.get_reports_for_app_desc(app_id)

    # Calculate rating from community reports
    community_rating, report_count = DataManager.get_app_rating_from_reports(app_id, reports)
    community_status = DataManager.get_app_status_from_reports(app_id, reports)
    platform_ratings = DataManager.get_app_ratings_by_platform(app_id, reports)

    if form.validate_on_submit():
        # Verify hCaptcha
        hcaptcha_response = request.form.get('h-captcha-response')
        if not verify_hcaptcha(hcaptcha_response):
            flash('Please complete the captcha verification.', 'danger')
            return render_template(
                'frontend/app_detail.html',
                app=app,
                category_map=category_map,
                form=form,
                reports=reports,
                hcaptcha_site_key=current_app.config['HCAPTCHA_SITE_KEY'],
                community_rating=community_rating,
                community_status=community_status,
                report_count=report_count,
                platform_ratings=platform_ratings
            )

        # Context shared by every platform reported in this submission
        reporter_name = form.reporter_name.data or 'Anonymous'
        device = form.custom_device.data if form.device.data == 'custom' else form.device.data
        sailfish_version = (
            form.custom_sailfish_version.data
            if form.sailfish_version.data == 'custom'
            else form.sailfish_version.data
        )
        native_app_name = (
            (form.custom_native_app.data or '').strip()
            if form.native_app.data == 'custom'
            else (form.native_app.data or None)
        )
        user_id = current_user.id if current_user.is_authenticated else None

        def _base_report():
            return {
                'app_id': app_id,
                'reporter_name': reporter_name,
                'device': device,
                'sailfish_version': sailfish_version,
                'app_version': form.app_version.data,
                'notes': form.notes.data,
                'user_id': user_id,
            }

        # Build one report per platform the user gave a status for
        report_entries = []
        if form.android_works.data:
            entry = _base_report()
            entry.update({
                'platform': 'android',
                'works': form.android_works.data,
                'dependency': form.dependency.data or None,
                'native_app_name': None,
            })
            report_entries.append(entry)
        if form.native_works.data:
            entry = _base_report()
            entry.update({
                'platform': 'native',
                'works': form.native_works.data,
                'dependency': None,
                'native_app_name': native_app_name,
            })
            report_entries.append(entry)
        if form.browser_works.data:
            entry = _base_report()
            entry.update({
                'platform': 'browser',
                'works': form.browser_works.data,
                'dependency': None,
                'native_app_name': None,
            })
            report_entries.append(entry)

        for entry in report_entries:
            new_report = DataManager.add_report(entry)
            # Log each report
            LogManager.log_action(
                user_id=user_id,
                username=current_user.username if current_user.is_authenticated else reporter_name,
                action=LogManager.ACTION_REPORT_ADDED,
                entity_type='report',
                entity_id=new_report.get('id'),
                old_data=None,
                new_data=new_report,
                description=f"{entry['platform'].capitalize()} report submitted for app {app_id}"
            )

        # If the user reported a brand-new (custom) native app, add it to the
        # app's catalogue entry so others can find it, with its store link.
        if form.native_works.data and form.native_app.data == 'custom' and native_app_name:
            added = DataManager.add_native_app_to_app(
                app_id, native_app_name, form.custom_native_app_url.data or ''
            )
            if added:
                LogManager.log_action(
                    user_id=user_id,
                    username=current_user.username if current_user.is_authenticated else reporter_name,
                    action=LogManager.ACTION_APP_EDITED,
                    entity_type='app',
                    entity_id=app_id,
                    old_data=None,
                    new_data={'native_app_name': native_app_name, 'store_url': form.custom_native_app_url.data or ''},
                    description=f'Community added native app "{native_app_name}"'
                )

        count = len(report_entries)
        flash(
            f'Thank you! Your {count} report{"s" if count != 1 else ""} '
            f'ha{"ve" if count != 1 else "s"} been submitted.',
            'success'
        )
        return redirect(url_for('frontend.app_detail', app_id=app_id))

    return render_template(
        'frontend/app_detail.html',
        app=app,
        category_map=category_map,
        form=form,
        reports=reports,
        hcaptcha_site_key=current_app.config['HCAPTCHA_SITE_KEY'],
        community_rating=community_rating,
        community_status=community_status,
        report_count=report_count,
        platform_ratings=platform_ratings
    )


@frontend_bp.route('/about')
def about():
    return render_template('frontend/about.html')


@frontend_bp.route('/submit-app', methods=['GET', 'POST'])
@limiter.limit("10 per hour", methods=["POST"])  # Rate limit app submissions
def submit_app():
    """Allow anyone to submit a new app by package name."""
    categories = DataManager.get_categories()
    form = AppSubmitForm()
    form.category.choices = [(c['slug'], c['name']) for c in categories]

    if form.validate_on_submit():
        package_name = form.android_package.data.strip()

        # Check if app already exists
        existing = DataManager.get_app_by_package(package_name)
        if existing:
            flash(f'This app is already in our database.', 'info')
            return redirect(url_for('frontend.app_detail', app_id=existing['id']))

        # Verify hCaptcha
        hcaptcha_response = request.form.get('h-captcha-response')
        if not verify_hcaptcha(hcaptcha_response):
            flash('Please complete the captcha verification.', 'danger')
            return render_template(
                'frontend/submit_app.html',
                form=form,
                hcaptcha_site_key=current_app.config['HCAPTCHA_SITE_KEY']
            )

        # Fetch info from Play Store, falling back to F-Droid
        info = fetch_and_update_app_info(package_name)

        if not info or not info.get('name'):
            flash(f'Could not find app "{package_name}" on the Play Store or F-Droid. Please check the package name.', 'danger')
            return render_template(
                'frontend/submit_app.html',
                form=form,
                hcaptcha_site_key=current_app.config['HCAPTCHA_SITE_KEY']
            )

        # Create new app entry
        app_data = {
            'android_name': info.get('name', package_name),
            'android_package': package_name,
            'android_description': (info.get('description', '') or '')[:500],
            'android_icon_url': info.get('local_icon_path') or info.get('icon_url', ''),
            'category': form.category.data,
            'countries': [],
            'native_exists': False,
            'native_name': '',
            'native_store_url': '',
            'native_rating': 'none',
            'additional_native_apps': [],
            'reports_count': 0
        }

        new_app = DataManager.add_app(app_data)
        flash(f'App "{app_data["android_name"]}" has been added! You can now submit a compatibility report.', 'success')
        return redirect(url_for('frontend.app_detail', app_id=new_app['id']))

    return render_template(
        'frontend/submit_app.html',
        form=form,
        hcaptcha_site_key=current_app.config['HCAPTCHA_SITE_KEY']
    )
