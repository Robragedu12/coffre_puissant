@echo off
set "JAVA_HOME=C:\Program Files\Java\jre1.8.0_481"
set "PATH=%JAVA_HOME%\bin;%PATH%"
REM Usage : generer_certificat.bat [IP_DU_SERVEUR]   (ex : generer_certificat.bat 192.168.1.225)
set IP=%1
if "%IP%"=="" set IP=127.0.0.1
set PASS=changeit
del serveur.p12 truststore.p12 serveur.cer 2>nul
keytool -genkeypair -alias coffre -keyalg RSA -keysize 3072 -validity 365 -dname "CN=localhost" -ext "SAN=dns:localhost,ip:127.0.0.1,ip:%IP%" -keystore serveur.p12 -storetype PKCS12 -storepass %PASS%
keytool -exportcert -alias coffre -keystore serveur.p12 -storepass %PASS% -file serveur.cer
keytool -importcert -alias coffre -file serveur.cer -keystore truststore.p12 -storetype PKCS12 -storepass %PASS% -noprompt
del serveur.cer
echo.
echo Fichiers crees : serveur.p12 (CLE PRIVEE, ne jamais commiter) et truststore.p12
