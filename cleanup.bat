@echo off
echo Cleaning up HTC Project Go Docker environment...

echo.
echo Stopping and removing containers, networks, and volumes...
docker-compose down -v

echo.
echo Removing any orphaned volumes...
docker volume prune -f

echo.
echo Removing any unused networks...
docker network prune -f

echo.
echo Cleanup complete!
echo.
echo To start fresh, run: docker-compose up -d
