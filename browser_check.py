"""Compatibility entry point for the current browser suite."""
import runpy

if __name__ == "__main__":
    runpy.run_module("tests.browser", run_name="__main__")
