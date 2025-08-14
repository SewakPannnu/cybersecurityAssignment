package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"time"

	models "cybersecuritysystem/common"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/nats-io/nats.go"
)

var esClient *elasticsearch.Client

// Simple counter to track received messages
var totalLogsReceived int64 = 0

func main() {
	log.Printf("DEBUG: ThreatAnalyzer service starting...")

	// --- Connect to Elasticsearch ---
	var err error

	// Use environment variable for Elasticsearch URL, fallback to default
	esURL := os.Getenv("ELASTICSEARCH_URL")
	if esURL == "" {
		esURL = "http://elasticsearch:9200"
	}

	cfg := elasticsearch.Config{
		Addresses: []string{esURL},
	}

	esClient, err = elasticsearch.NewClient(cfg)
	if err != nil {
		log.Fatalf("Error creating Elasticsearch client: %v", err)
	}

	log.Printf("DEBUG: Elasticsearch client created successfully")

	// Small delay to ensure Elasticsearch is fully ready
	log.Printf("DEBUG: Waiting for Elasticsearch to be fully ready...")
	time.Sleep(5 * time.Second)

	// Test Elasticsearch connection
	info, err := esClient.Info()
	if err != nil {
		log.Fatalf("Error connecting to Elasticsearch: %v", err)
	}
	defer info.Body.Close()
	log.Println("Successfully connected to Elasticsearch")

	// Connect to NATS
	log.Printf("DEBUG: Connecting to NATS...")
	nc, err := nats.Connect(nats.DefaultURL)
	if err != nil {
		log.Fatalf("Failed to connect to NATS: %v", err)
	}
	defer nc.Drain()

	log.Printf("DEBUG: Successfully connected to NATS")

	// Start goroutine for processing log.analyse messages
	log.Printf("DEBUG: Starting log.analyse message processor...")
	go processAnalyseMessages(nc)

	// Start goroutine for processing threat get messages
	log.Printf("DEBUG: Starting threat get message processor...")
	go processThreatGetMessages(nc)

	// Start goroutine for processing new.analyze messages
	log.Printf("DEBUG: Starting new.analyze message processor...")
	go processNewAnalyzeMessages(nc)

	log.Println("ThreatAnalyzer service started successfully")
	log.Println("Listening on log.analyse, threats.getAll, threats.getById, threats.search & new.analyze.")

	// Start statistics reporting goroutine
	go reportStatistics()

	// Keep main goroutine alive
	log.Printf("DEBUG: Main goroutine waiting indefinitely...")
	select {}
}

// reportStatistics prints received count every 30 seconds
func reportStatistics() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		received := atomic.LoadInt64(&totalLogsReceived)
		log.Printf("=== THREAT ANALYZER STATISTICS ===")
		log.Printf("Total Logs Received: %d", received)
		log.Printf("==================================")
	}
}

// processAnalyseMessages processes log.analyse messages asynchronously
func processAnalyseMessages(nc *nats.Conn) {
	log.Println("Analyse message processor started")

	// Subscribe to log.analyse
	sub, err := nc.Subscribe("log.analyse", func(m *nats.Msg) {
		// Increment counter and process asynchronously
		atomic.AddInt64(&totalLogsReceived, 1)

		// Process message asynchronously
		go func(msg *nats.Msg) {
			log.Printf("DEBUG: Processing log.analyse message asynchronously: %s", string(msg.Data))

			// Parse the LogWrapper from message
			var logWrapper models.LogWrapper
			if err := json.Unmarshal(msg.Data, &logWrapper); err != nil {
				log.Printf("Error parsing log.analyse request: %v", err)
				return
			}

			log.Printf("DEBUG: Successfully parsed log.analyse message - UserID: %s, Action: %s, Timestamp: %s",
				logWrapper.UserID, logWrapper.Action, logWrapper.Timestamp.Format(time.RFC3339))

			// Run all threat detection functions
			threatFunctions := []func(models.LogWrapper) error{
				detectBruteForceLoginWithFileAccess, // Rule 1
				detectPrivilegeEscalation,           // Rule 2
				detectAccountTakeover,               // Rule 3
				detectDataExfiltration,              // Rule 4
				detectOffHoursFileAccess,            // Rule 5
				detectOffHoursDatabaseQuery,         // Rule 6
			}

			log.Printf("DEBUG: Running %d threat detection functions for user: %s", len(threatFunctions), logWrapper.UserID)

			for i, detectFunc := range threatFunctions {
				log.Printf("DEBUG: Running threat detection function %d for user: %s", i+1, logWrapper.UserID)
				err := detectFunc(logWrapper)
				if err != nil {
					log.Printf("Threat detection error for user %s: %v", logWrapper.UserID, err)
					// Continue with other detections even if one fails
				}
			}

			log.Printf("DEBUG: Completed threat analysis for user: %s", logWrapper.UserID)
		}(m)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to log.analyse: %v", err)
	}
	defer sub.Unsubscribe()

	log.Printf("DEBUG: Successfully subscribed to log.analyse")

	// Keep this goroutine alive
	select {}
}

func processNewAnalyzeMessages(nc *nats.Conn) {
	log.Println("New analyze message processor started")

	// Subscribe to new.analyze
	sub, err := nc.Subscribe("new.analyze", func(m *nats.Msg) {
		log.Printf("Received new.analyze message: %s", string(m.Data))

		// Parse the request
		var request struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing new.analyze request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		log.Printf("Starting bulk threat analysis for all logs...")

		// Process bulk analysis asynchronously
		go func() {
			// Step 1: Get all logs from LogIngestor service
			logs, err := getAllLogsFromLogIngestor(nc)
			if err != nil {
				log.Printf("Error getting logs from LogIngestor: %v", err)
				m.Respond([]byte(`{"status":"error","message":"Failed to retrieve logs"}`))
				return
			}

			log.Printf("Retrieved %d logs for threat analysis", len(logs))

			// Step 2: Analyze each log for threats
			analyzedCount := 0
			newThreatsFound := 0

			for _, logEntry := range logs {
				// Check if threat already exists for this log ID
				threatExists, err := checkThreatExists(logEntry.LogID)
				if err != nil {
					log.Printf("Error checking threat existence for log %s: %v", logEntry.LogID, err)
					continue
				}

				if threatExists {
					log.Printf("Threat already exists for log %s, skipping", logEntry.LogID)
					continue
				}

				// Analyze log for threats
				threatDetected, err := analyzeLogForThreats(logEntry)
				if err != nil {
					log.Printf("Error analyzing log %s: %v", logEntry.LogID, err)
					continue
				}

				analyzedCount++
				if threatDetected {
					newThreatsFound++
					log.Printf("New threat detected for log %s", logEntry.LogID)
				}
			}

			// Step 3: Get total threats count from database
			totalThreats, err := getTotalThreatsCount()
			if err != nil {
				log.Printf("Error getting total threats count: %v", err)
				// Continue with response, but use newThreatsFound as fallback
				totalThreats = newThreatsFound
			}

			// Step 4: Return analysis results
			response := struct {
				Status          string `json:"status"`
				Message         string `json:"message"`
				LogsAnalyzed    int    `json:"logsAnalyzed"`
				NewThreatsFound int    `json:"newThreatsFound"`
				TotalThreats    int    `json:"totalThreats"`
				Timestamp       string `json:"timestamp"`
			}{
				Status:          "success",
				Message:         "Threat analysis completed",
				LogsAnalyzed:    analyzedCount,
				NewThreatsFound: newThreatsFound,
				TotalThreats:    totalThreats,
				Timestamp:       time.Now().Format(time.RFC3339),
			}

			responseData, err := json.Marshal(response)
			if err != nil {
				log.Printf("Error marshaling response: %v", err)
				m.Respond([]byte(`{"status":"error","message":"Failed to create response"}`))
				return
			}

			m.Respond(responseData)
			log.Printf("Bulk threat analysis completed: %d logs analyzed, %d new threats found, %d total threats in database",
				analyzedCount, newThreatsFound, totalThreats)
		}()
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to new.analyze: %v", err)
	}
	defer sub.Unsubscribe()

	log.Printf("DEBUG: Successfully subscribed to new.analyze")

	// Keep this goroutine alive
	select {}
}

// getTotalThreatsCount gets the total number of threats in the database
func getTotalThreatsCount() (int, error) {
	// Query Elasticsearch for total threats count
	query := map[string]interface{}{
		"query": map[string]interface{}{
			"match_all": map[string]interface{}{},
		},
		"size": 0, // We only want the count, not the documents
	}

	queryJSON, err := json.Marshal(query)
	if err != nil {
		return 0, err
	}

	res, err := esClient.Search(
		esClient.Search.WithIndex("threats"),
		esClient.Search.WithBody(bytes.NewReader(queryJSON)),
	)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()

	if res.IsError() {
		return 0, fmt.Errorf("elasticsearch error: %s", res.String())
	}

	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return 0, err
	}

	hits := result["hits"].(map[string]interface{})
	total := hits["total"].(map[string]interface{})
	count := total["value"].(float64)

	return int(count), nil
}

// getAllLogsFromLogIngestor retrieves all logs from the LogIngestor service
func getAllLogsFromLogIngestor(nc *nats.Conn) ([]models.LogWrapper, error) {
	// Create request to get all logs
	request := struct {
		Type   string `json:"type"`
		Limit  int    `json:"limit"`
		Offset int    `json:"offset"`
	}{
		Type:   "logs.getAll",
		Limit:  1000, // Get a large batch
		Offset: 0,
	}

	requestData, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}

	// Send request to LogIngestor service
	reply, err := nc.Request("logs.getAll", requestData, 10*time.Second)
	if err != nil {
		return nil, err
	}

	// Parse response
	var response struct {
		Status  string              `json:"status"`
		Message string              `json:"message"`
		Data    []models.LogWrapper `json:"data"`
		Total   int                 `json:"total"`
	}

	if err := json.Unmarshal(reply.Data, &response); err != nil {
		return nil, err
	}

	if response.Status != "success" {
		return nil, fmt.Errorf("failed to get logs: %s", response.Message)
	}

	return response.Data, nil
}

// checkThreatExists checks if a threat already exists for a given log ID
func checkThreatExists(logID string) (bool, error) {
	// Query Elasticsearch for existing threat
	query := map[string]interface{}{
		"query": map[string]interface{}{
			"term": map[string]interface{}{
				"id": logID,
			},
		},
		"size": 1,
	}

	queryJSON, err := json.Marshal(query)
	if err != nil {
		return false, err
	}

	res, err := esClient.Search(
		esClient.Search.WithIndex("threats"),
		esClient.Search.WithBody(bytes.NewReader(queryJSON)),
	)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()

	if res.IsError() {
		return false, fmt.Errorf("elasticsearch error: %s", res.String())
	}

	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return false, err
	}

	hits := result["hits"].(map[string]interface{})
	total := hits["total"].(map[string]interface{})
	count := total["value"].(float64)

	return count > 0, nil
}

// analyzeLogForThreats analyzes a single log for threats using existing detection functions
func analyzeLogForThreats(logWrapper models.LogWrapper) (bool, error) {
	log.Printf("DEBUG: Analyzing log %s for threats", logWrapper.LogID)

	// Run all threat detection functions
	threatFunctions := []func(models.LogWrapper) error{
		detectBruteForceLoginWithFileAccess, // Rule 1
		detectPrivilegeEscalation,           // Rule 2
		detectAccountTakeover,               // Rule 3
		detectDataExfiltration,              // Rule 4
		detectOffHoursFileAccess,            // Rule 5
		detectOffHoursDatabaseQuery,         // Rule 6
	}

	threatDetected := false

	for i, detectFunc := range threatFunctions {
		log.Printf("DEBUG: Running threat detection function %d for log %s", i+1, logWrapper.LogID)
		err := detectFunc(logWrapper)
		if err != nil {
			log.Printf("Threat detection error for log %s: %v", logWrapper.LogID, err)
			// Continue with other detections even if one fails
		} else {
			// If no error, check if a threat was created
			exists, err := checkThreatExists(logWrapper.LogID)
			if err != nil {
				log.Printf("Error checking threat creation for log %s: %v", logWrapper.LogID, err)
			} else if exists {
				threatDetected = true
				log.Printf("Threat detected and created for log %s", logWrapper.LogID)
				break // Stop checking other functions since threat was found
			}
		}
	}

	return threatDetected, nil
}

// processThreatGetMessages processes threat get messages sequentially
func processThreatGetMessages(nc *nats.Conn) {
	log.Println("Threat get message processor started")

	// Subscribe to threats.getAll
	sub1, err := nc.Subscribe("threats.getAll", func(m *nats.Msg) {
		log.Printf("Received threats.getAll message: %s", string(m.Data))

		// Parse the request
		var request GetAllThreatsRequest
		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing threats.getAll request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		log.Printf("Parsed getAll request - Limit: %d, Offset: %d", request.Limit, request.Offset)

		// Query all threats from Elasticsearch
		results, err := getAllThreatsFromElasticsearch(request)
		if err != nil {
			log.Printf("Error querying all threats from Elasticsearch: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Failed to query threats"}`))
			return
		}

		log.Printf("Sending getAll response: %s", string(results))
		// Send results
		m.Respond(results)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to threats.getAll: %v", err)
	}
	defer sub1.Unsubscribe()

	// Subscribe to threats.getById
	sub2, err := nc.Subscribe("threats.getById", func(m *nats.Msg) {
		log.Printf("Received threats.getById message: %s", string(m.Data))

		// Parse the request
		var request GetThreatByIdRequest
		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing threats.getById request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		log.Printf("Parsed request for threat ID: %s", request.ThreatID)

		// Query specific threat from Elasticsearch
		results, err := getThreatByIdFromElasticsearch(request)
		if err != nil {
			log.Printf("Error querying threat by ID from Elasticsearch: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Failed to query threat"}`))
			return
		}

		log.Printf("Sending response for threat ID %s: %s", request.ThreatID, string(results))
		// Send results
		m.Respond(results)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to threats.getById: %v", err)
	}
	defer sub2.Unsubscribe()

	// Subscribe to threats.search
	sub3, err := nc.Subscribe("threats.search", func(m *nats.Msg) {
		log.Printf("Received threats.search message: %s", string(m.Data))

		// Parse the request
		var request SearchThreatsRequest
		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing threats.search request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		log.Printf("Parsed search request - Limit: %d, Offset: %d", request.Limit, request.Offset)
		if request.UserID != nil {
			log.Printf("Search filter - UserID: %s", *request.UserID)
		}
		if request.ThreatType != nil {
			log.Printf("Search filter - ThreatType: %s", *request.ThreatType)
		}
		if request.Severity != nil {
			log.Printf("Search filter - Severity: %s", *request.Severity)
		}
		if request.TimeRange != nil {
			log.Printf("Search filter - TimeRange: %s to %s",
				request.TimeRange.StartTime.Format(time.RFC3339),
				request.TimeRange.EndTime.Format(time.RFC3339))
		}

		// Query threats from Elasticsearch with filters
		results, err := searchThreatsFromElasticsearch(request)
		if err != nil {
			log.Printf("Error searching threats from Elasticsearch: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Failed to search threats"}`))
			return
		}

		log.Printf("Sending search response: %s", string(results))
		// Send results
		m.Respond(results)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to threats.search: %v", err)
	}
	defer sub3.Unsubscribe()

	// Keep this goroutine alive
	select {}
}
