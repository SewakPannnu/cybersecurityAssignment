@echo off
echo ========================================
echo HTC Project Go - Build and Run Script
echo ========================================

echo.
echo Step 1: Cleaning up any existing containers and volumes...
docker-compose down -v

echo.
echo Step 2: Removing any orphaned volumes and networks...
docker volume prune -f
docker network prune -f

echo.
echo Step 3: Building the application image...
docker-compose build --no-cache

echo.
echo Step 4: Starting all services...
docker-compose up -d

echo.
echo Step 5: Waiting for services to be ready...
timeout /t 10 /nobreak > nul

echo.
echo Step 6: Checking service status...
docker-compose ps

echo.
echo Step 7: Testing API Gateway health...
curl -s http://localhost:8080/health

echo.
echo ========================================
echo Build and deployment complete!
echo ========================================
echo.
echo Services running on:
echo - API Gateway: http://localhost:8080
echo - NATS Server: localhost:4222
echo - NATS HTTP: localhost:8222
echo - Elasticsearch: localhost:9200
echo.
echo To view logs: docker-compose logs -f
echo To stop services: docker-compose down
echo To cleanup everything: cleanup.bat
