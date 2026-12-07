@echo off
setlocal
cd /d "%~dp0"

where javac >nul 2>&1
if errorlevel 1 (
    echo javac est introuvable dans le PATH.
    echo Installez un JDK 25 compatible, ou ajoutez son dossier bin au PATH.
    echo Executer temporairement : set "JAVA_HOME=C:\chemin\vers\jdk-25"
    echo puis : set "PATH=%JAVA_HOME%\bin;%PATH%"
    exit /b 1
)

if exist build rmdir /s /q build
mkdir build\classes build\manifests

for /r src %%f in (*.java) do @echo %%f >> build\sources.txt
javac -encoding UTF-8 -d build\classes @build\sources.txt
if errorlevel 1 exit /b 1

> build\manifests\serveur.mf echo Manifest-Version: 1.0
>> build\manifests\serveur.mf echo Main-Class: reseau.Serveur
>> build\manifests\serveur.mf echo.

> build\manifests\ihm.mf echo Manifest-Version: 1.0
>> build\manifests\ihm.mf echo Main-Class: IHM.CoffreFortUI
>> build\manifests\ihm.mf echo.

jar cfm coffre-serveur.jar build\manifests\serveur.mf -C build\classes .
jar cfm coffre-ihm.jar build\manifests\ihm.mf -C build\classes .

echo Executables crees :
echo   coffre-serveur.jar
echo   coffre-ihm.jar
