#!/usr/bin/env python
import os
import sys

if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    os.environ.setdefault("DJANGO_DEBUG", "true")  # local development entry point only; wsgi.py never does this
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)
