# Cybersecurity Project - Architecture Overview

## System Architecture

A real-time cybersecurity log analysis system with threat detection capabilities.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              CLIENT LAYER                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │   Web App   │  │ Mobile App  │  │   CLI Tool  │  │   Scripts   │        │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘        │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ HTTP/REST API
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                            API GATEWAY LAYER                                │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────────────────┐ │
│  │                        API Gateway (Port 8080)                         │ │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐   │ │
│  │  │ Log Handler │  │Threat Handler│  │Search Handler│  │Health Check │   │ │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘   │ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ NATS Messages
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           MESSAGING LAYER                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────────────────┐ │
│  │                    NATS Server (Port 4222/8222)                        │ │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐   │ │
│  │  │   Core NATS │  │  JetStream  │  │   Clustering│  │   Monitoring│   │ │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘   │ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ Pub/Sub Topics
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          MICROSERVICES LAYER                                │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │Log Ingestor │  │Threat Analyzer│  │ CSV Loader │  │Future Service│        │
│  │             │  │             │  │            │  │             │        │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘        │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ Data Storage
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                            DATA LAYER                                       │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────────────────────┐ │
│  │                   Elasticsearch (Port 9200/9300)                       │ │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐   │ │
│  │  │   Logs Index│  │Threats Index│  │Analytics Index│  │Metadata Index│   │ │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘   │ │
│  └─────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Core Data Flow

### 1. Log Ingestion Flow (Real-time)

```
Client Request → API Gateway → Log Ingestor → Elasticsearch (Logs)
                                    │
                                    ▼ (Async)
                            Threat Analyzer → Elasticsearch (Threats)
```

### 2. Threat Analysis Flow (Manual/Get)

```
Client Request → API Gateway → Threat Analyzer → Elasticsearch → Response
```

## Component Details

### API Gateway
- **Port**: 8080
- **Role**: Single entry point for all client requests
- **Handlers**: Log, Threat, Search, Health
- **Communication**: HTTP to clients, NATS to services

### NATS Server
- **Port**: 4222 (client), 8222 (monitoring)
- **Role**: Message broker for inter-service communication
- **Features**: Pub/Sub, Request/Response, JetStream persistence

### Log Ingestor
- **Role**: Process and store incoming logs
- **Flow**: Receive logs → Validate → Enrich → Store → Trigger threat analysis
- **Storage**: Elasticsearch logs index

### Threat Analyzer
- **Role**: Real-time and manual threat detection
- **Modes**: 
  - Async: Triggered by log ingestion
  - Manual: Direct API calls for analysis
- **Storage**: Elasticsearch threats index

### Elasticsearch
- **Port**: 9200 (HTTP), 9300 (transport)
- **Indices**: logs, threats, analytics, metadata
- **Role**: Primary data store and search engine
