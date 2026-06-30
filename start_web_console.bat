@echo off
cd /d "%~dp0"
python -m src.agent_guard.webapp --port 8765
pause
