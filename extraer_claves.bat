@echo off
rem Arrastra VARIAS fotos de QR encima de este .bat a la vez,
rem o haz doble clic y pega las rutas.
py -3.13 "%~dp0extraer_claves_ga.py" %*
if errorlevel 1 py "%~dp0extraer_claves_ga.py" %*
pause
