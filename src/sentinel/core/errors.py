"""Turns technical errors into a sentence that says what to do next."""

from __future__ import annotations

import errno
import socket
import sqlite3
import ssl
import sys
import urllib.error


def explain_error(error: BaseException) -> str:
    """Describe an error for the user.  Messages written by SENTINEL itself are kept."""
    if isinstance(error, urllib.error.URLError) and isinstance(error.reason, BaseException):
        error = error.reason
    if isinstance(error, MemoryError):
        return "There is not enough free memory. Close other programs, or open a smaller part of the file."
    if isinstance(error, sqlite3.Error):
        text = str(error)
        if "locked" in text:
            return "The database is busy. Wait for other work to end, or close a second SENTINEL window, then try again."
        if "malformed" in text or "not a database" in text:
            return "The database is damaged. Choose a new database file in Settings, then open your evidence again."
        if "full" in text:
            return "The disk is full. Free some space, then try again."
        return f"The database reported a problem: {text}. Restart SENTINEL; if it happens again, choose a new database file in Settings."
    if isinstance(error, (ssl.SSLError, ssl.CertificateError)):
        return "The secure connection failed. Check the date and time of this computer, and whether a proxy is in the way."
    if isinstance(error, (socket.gaierror, ConnectionError)):
        return "The server could not be reached. Check the internet connection, then try again."
    if isinstance(error, TimeoutError):
        return "The server took too long to answer. Try again in a moment."
    if isinstance(error, OSError) and error.errno is not None:
        name = f" {error.filename}" if error.filename else ""
        if error.errno in (errno.EACCES, errno.EPERM):
            help_text = "Copy the file to your own folder, or start SENTINEL as administrator." if sys.platform == "win32" else (
                "Copy the file to your own folder, or add yourself to the group that may read it."
            )
            return f"You may not read{name or ' this file'}. {help_text}"
        if error.errno == errno.ENOENT:
            return f"The file{name} is not there any more. Check whether it was moved, renamed, or deleted."
        if error.errno == errno.ENOSPC:
            return "The disk is full. Free some space, then try again."
        if error.errno == errno.EISDIR:
            return f"{name.strip() or 'This'} is a folder. Choose a file inside it."
    return str(error) or f"Something unexpected went wrong ({type(error).__name__}). The application log has the details."
