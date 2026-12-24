@echo off
REM Double-click this file to run all automated tests and the performance benchmark (Windows).
cd /d "%~dp0"
title CENG625 - Tests and Benchmark
echo ================= AUTOMATED TESTS =================
python -m unittest discover tests -v
echo.
echo ================= PERFORMANCE BENCHMARK =================
python tests\benchmark.py
echo.
pause
