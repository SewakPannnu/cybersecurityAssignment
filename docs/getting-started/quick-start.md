# Quick Start Guide

Get the Cybersecurity Project running in under 5 minutes.

## Prerequisites
- Docker Desktop running
- 4GB RAM, 10GB disk space
- Git

## Setup & Run

```bash
# Clone or download  and navigate
git clone <repository-url>
cd Cybersecurity_Project_go

# Build and start everything
./build-and-run.bat
```

## Verify Installation

```bash
# Check services
docker-compose ps

# Test API
curl http://localhost:8080/api/health
```

## Next Steps
- Load Postman collection or use curl to send logs
- Check `docs/` for detailed API documentation