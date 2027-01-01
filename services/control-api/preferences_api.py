"""Self-scoped UI preferences: ``GET``/``PUT /me/preferences``.

Every authenticated role reads and writes only its own row. An impersonation
session authenticates as the impersonated user, so it reads and writes that
user's preferences (theme/page size are display settings, not credentials;
impersonation.IMPERSONATION_DENY does not list this path). The static legacy
token has no user row: it gets the defaults and cannot save.

A missing row means "all defaults"; the first PUT creates it. Values are
validated here (language against SUPPORTED_LANGUAGES, landing page against a
page-key pattern) and again by the table CHECKs (migration 068).
"""
from __future__ import annotations

import re
from typing import Literal

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

# Languages the panel can render. Turkish is the source language (identity,
# no dictionary). To ship English: add 'en' here, add static/i18n/en.js and
# allow it in browser.py I18N_LANGS (see docs/i18n.md).
SUPPORTED_LANGUAGES = ('tr', 'en')
LANGUAGE_LABELS = {'tr': 'Türkçe', 'en': 'English'}
THEMES = ('system', 'light', 'dark')
PAGE_SIZES = (10, 25, 50, 100)
PAGE_KEY = re.compile(r'^[a-z][a-z0-9-]{0,39}$')
DEFAULTS = {'theme': 'system', 'language': 'tr', 'page_size': 25,
            'landing_page': None}


class PreferencesUpdate(BaseModel):
    """Partial update: omitted fields keep their stored value."""
    model_config = ConfigDict(extra='forbid')
    theme: Literal['system', 'light', 'dark'] | None = None
    language: str | None = Field(default=None, max_length=8)
    page_size: Literal[10, 25, 50, 100] | None = None
    landing_page: str | None = Field(default=None, max_length=40)

    @field_validator('language')
    @classmethod
    def known_language(cls, value):
        if value is not None and value not in SUPPORTED_LANGUAGES:
            raise ValueError('Unsupported language')
        return value

    @field_validator('landing_page')
    @classmethod
    def page_key(cls, value):
        if value is None or value == '':
            return value
        if not PAGE_KEY.fullmatch(value):
            raise ValueError('Invalid landing page')
        return value


def public(row):
    prefs = dict(DEFAULTS)
    if row:
        for key in DEFAULTS:
            if row.get(key) is not None:
                prefs[key] = row[key]
        if prefs['language'] not in SUPPORTED_LANGUAGES:
            # A language removed from the build falls back to the source.
            prefs['language'] = DEFAULTS['language']
    return prefs


def options():
    return {'themes': list(THEMES), 'page_sizes': list(PAGE_SIZES),
            'languages': [{'code': code, 'label': LANGUAGE_LABELS.get(code, code)}
                          for code in SUPPORTED_LANGUAGES]}


def read(db, user_id):
    """Return (preferences, stored) for one user; no row = defaults."""
    if not user_id:
        return public(None), False
    row = db.execute(
        'SELECT theme,language,page_size,landing_page FROM user_preferences'
        ' WHERE user_id=%s', (user_id,)).fetchone()
    return public(row), row is not None


def install_preferences(app, connect, authenticate):
    """Mount the self-scoped preference routes. ``app.py`` wires it only."""

    @app.get('/me/preferences')
    def get_preferences(user=Depends(authenticate)):
        with connect() as db:
            prefs, stored = read(db, user.get('id'))
        # ``stored`` lets the browser migrate a theme it cached before the
        # server-side store existed (first GET after deploy).
        return {'preferences': prefs, 'stored': stored, 'options': options()}

    @app.put('/me/preferences')
    def put_preferences(body: PreferencesUpdate, user=Depends(authenticate)):
        user_id = user.get('id')
        if not user_id or user.get('legacy'):
            raise HTTPException(409, 'Bu oturumun kaydedilebilir tercihleri yok')
        given = body.model_dump(exclude_unset=True)
        with connect() as db:
            current, _ = read(db, user_id)
            for key, value in given.items():
                if key == 'landing_page':
                    current[key] = value or None
                elif value is not None:
                    current[key] = value
            db.execute(
                'INSERT INTO user_preferences(user_id,theme,language,page_size,landing_page,updated_at)'
                ' VALUES(%s,%s,%s,%s,%s,now())'
                ' ON CONFLICT (user_id) DO UPDATE SET theme=EXCLUDED.theme,'
                ' language=EXCLUDED.language,page_size=EXCLUDED.page_size,'
                ' landing_page=EXCLUDED.landing_page,updated_at=now()',
                (user_id, current['theme'], current['language'],
                 current['page_size'], current['landing_page']))
        return {'preferences': current, 'stored': True, 'options': options()}
