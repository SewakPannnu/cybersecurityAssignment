package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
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

// Global atomic counter for unique ID generation
var idCounter int64 = 0

func main() {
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

	// Small delay to ensure Elasticsearch is fully ready
	log.Println("Waiting for Elasticsearch to be fully ready...")
	time.Sleep(5 * time.Second)

	// Test Elasticsearch connection
	info, err := esClient.Info()
	if err != nil {
		log.Fatalf("Error connecting to Elasticsearch: %v", err)
	}
	defer info.Body.Close()
	log.Println("Successfully connected to Elasticsearch")

	// --- Connect to NATS ---
	nc, err := nats.Connect(nats.DefaultURL)
	if err != nil {
		log.Fatalf("Failed to connect to NATS: %v", err)
	}
	defer nc.Drain()

	// Start goroutine for processing logs.create messages
	go processCreateMessages(nc)

	// Start goroutine for processing logs get messages
	go processGetMessages(nc)

	log.Println("LogIngestor service started successfully")
	log.Println("Listening on logs.create, logs.getAll, logs.getById & logs.search.")

	// Keep main goroutine alive
	select {}
}

// processCreateMessages processes logs.create messages sequentially
func processCreateMessages(nc *nats.Conn) {
	log.Println("Create message processor started")

	// Subscribe to logs.create
	sub, err := nc.Subscribe("logs.create", func(m *nats.Msg) {
		// Parse the request
		var request struct {
			Type string         `json:"type"`
			Data models.UserLog `json:"data"`
		}

		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing logs.create request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		// Store log in Elasticsearch
		logID, err := storeLogInElasticsearch(request.Data)
		if err != nil {
			log.Printf("Error storing log in Elasticsearch: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Failed to store log"}`))
			return
		}

		// Send success response with log ID
		response := fmt.Sprintf(`{"status":"created","logId":"%s","timestamp":"%s"}`,
			logID, time.Now().Format(time.RFC3339))
		m.Respond([]byte(response))

		pushToThreatAnalyzer(nc, request.Data, logID)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to logs.create: %v", err)
	}
	defer sub.Unsubscribe()

	// Keep this goroutine alive
	select {}
}

// processGetMessages processes logs.get messages sequentially
func processGetMessages(nc *nats.Conn) {
	log.Println("Get message processor started")

	// Subscribe to logs.getAll
	sub1, err := nc.Subscribe("logs.getAll", func(m *nats.Msg) {
		// Parse the request
		var request models.GetAllLogsRequest
		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing logs.getAll request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		// Query all logs from Elasticsearch
		results, err := getAllLogsFromElasticsearch(request)
		if err != nil {
			log.Printf("Error querying all logs from Elasticsearch: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Failed to query logs"}`))
			return
		}

		// Send results
		m.Respond(results)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to logs.getAll: %v", err)
	}
	defer sub1.Unsubscribe()

	// Subscribe to logs.getById
	sub2, err := nc.Subscribe("logs.getById", func(m *nats.Msg) {
		log.Printf("Received logs.getById message: %s", string(m.Data))

		// Parse the request
		var request models.GetLogByIdRequest
		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing logs.getById request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		log.Printf("Parsed request for log ID: %s", request.LogID)

		// Query specific log from Elasticsearch
		results, err := getLogByIdFromElasticsearch(request)
		if err != nil {
			log.Printf("Error querying log by ID from Elasticsearch: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Failed to query log"}`))
			return
		}

		log.Printf("Sending response for log ID %s: %s", request.LogID, string(results))
		// Send results
		m.Respond(results)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to logs.getById: %v", err)
	}
	defer sub2.Unsubscribe()

	// Subscribe to logs.search
	sub3, err := nc.Subscribe("logs.search", func(m *nats.Msg) {
		log.Printf("Received logs.search message: %s", string(m.Data))

		// Parse the request
		var request models.SearchLogsRequest
		if err := json.Unmarshal(m.Data, &request); err != nil {
			log.Printf("Error parsing logs.search request: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Invalid request format"}`))
			return
		}

		log.Printf("Parsed search request - Type: %s, Limit: %d, Offset: %d", request.Type, request.Limit, request.Offset)
		if request.UserID != nil {
			log.Printf("Search filter - UserID: %s", *request.UserID)
		}
		if request.Source != nil {
			log.Printf("Search filter - Source: %s", *request.Source)
		}
		if request.TimeRange != nil {
			log.Printf("Search filter - TimeRange: %s to %s",
				request.TimeRange.StartTime.Format(time.RFC3339),
				request.TimeRange.EndTime.Format(time.RFC3339))
		}

		// Query logs from Elasticsearch with filters
		results, err := searchLogsFromElasticsearch(request)
		if err != nil {
			log.Printf("Error searching logs from Elasticsearch: %v", err)
			m.Respond([]byte(`{"status":"error","message":"Failed to search logs"}`))
			return
		}

		log.Printf("Sending search response: %s", string(results))
		// Send results
		m.Respond(results)
	})
	if err != nil {
		log.Fatalf("Failed to subscribe to logs.search: %v", err)
	}
	defer sub3.Unsubscribe()

	// Keep this goroutine alive
	select {}
}

// generateUniqueID generates a unique document ID using atomic counter + timestamp + random suffix
func generateUniqueID() string {
	// Atomically increment the counter
	counter := atomic.AddInt64(&idCounter, 1)

	// Generate a random 4-byte suffix for additional uniqueness
	randomBytes := make([]byte, 4)
	rand.Read(randomBytes)
	randomSuffix := hex.EncodeToString(randomBytes)

	// Format: YYYYMMDDHHMMSS-COUNTER-RANDOM
	return fmt.Sprintf("%s-%06d-%s",
		time.Now().Format("20060102150405"),
		counter,
		randomSuffix)
}

// storeLogInElasticsearch stores a log document in Elasticsearch
func storeLogInElasticsearch(userLog models.UserLog) (string, error) {
	// Convert UserLog to JSON
	data, err := json.Marshal(userLog)
	if err != nil {
		return "", err
	}

	// Generate unique document ID
	docID := generateUniqueID()

	// Index the document in userlogs index (Elasticsearch will create it automatically)
	res, err := esClient.Index(
		"userlogs",
		bytes.NewReader(data),
		esClient.Index.WithDocumentID(docID),
		esClient.Index.WithRefresh("true"),
	)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	if res.IsError() {
		return "", fmt.Errorf("elasticsearch error: %s", res.String())
	}

	return docID, nil
}
func parseESLogs(result map[string]interface{}, limit, offset int) models.LogsResponse {
	response := models.LogsResponse{
		Status:    "success",
		Message:   "Logs retrieved successfully",
		Limit:     limit,
		Offset:    offset,
		Timestamp: time.Now(),
	}

	// Check if this is a search response (has hits) or a single document response (has _source)
	if hits, ok := result["hits"].(map[string]interface{}); ok {
		// This is a search response
		response.Message = "All logs retrieved successfully"

		if total, ok := hits["total"].(map[string]interface{}); ok {
			if value, ok := total["value"].(float64); ok {
				response.Total = int(value)
			}
		}

		if hitList, ok := hits["hits"].([]interface{}); ok {
			logWrappers := make([]models.LogWrapper, 0, len(hitList))
			for _, hit := range hitList {
				if hitMap, ok := hit.(map[string]interface{}); ok {
					wrapper := parseLogWrapper(hitMap)
					logWrappers = append(logWrappers, wrapper)
				}
			}
			response.Data = logWrappers
		}
	} else if sourceData, ok := result["_source"].(map[string]interface{}); ok {
		// This is a single document response (from esClient.Get())
		response.Message = "Log retrieved successfully"
		response.Total = 1

		var wrapper models.LogWrapper

		// Set the log ID
		if id, ok := result["_id"].(string); ok {
			wrapper.LogID = id
		}

		// Parse the source data
		wrapper = parseLogWrapperFromSource(sourceData, wrapper)
		response.Data = []models.LogWrapper{wrapper}
	}

	return response
}

// parseLogWrapper parses a log wrapper from a search hit
func parseLogWrapper(hitMap map[string]interface{}) models.LogWrapper {
	var wrapper models.LogWrapper

	if id, ok := hitMap["_id"].(string); ok {
		wrapper.LogID = id
	}
	if sourceData, ok := hitMap["_source"].(map[string]interface{}); ok {
		wrapper = parseLogWrapperFromSource(sourceData, wrapper)
	}

	return wrapper
}

// parseLogWrapperFromSource parses log data from _source
func parseLogWrapperFromSource(sourceData map[string]interface{}, wrapper models.LogWrapper) models.LogWrapper {
	if userId, ok := sourceData["userId"].(string); ok {
		wrapper.UserID = userId
	}
	if ipAddress, ok := sourceData["ipAddress"].(string); ok {
		wrapper.IPAddress = ipAddress
	}
	if action, ok := sourceData["action"].(string); ok {
		wrapper.Action = action
	}
	if timestampStr, ok := sourceData["timestamp"].(string); ok {
		if timestamp, err := time.Parse(time.RFC3339, timestampStr); err == nil {
			wrapper.Timestamp = timestamp
		}
	}
	if fileName, ok := sourceData["fileName"].(string); ok {
		wrapper.FileName = &fileName
	}
	if databaseQuery, ok := sourceData["databaseQuery"].(string); ok {
		wrapper.DatabaseQuery = &databaseQuery
	}

	return wrapper
}

// getAllLogsFromElasticsearch retrieves all logs with pagination
func getAllLogsFromElasticsearch(request models.GetAllLogsRequest) ([]byte, error) {
	// Build query to get all logs
	query := map[string]interface{}{
		"query": map[string]interface{}{
			"match_all": map[string]interface{}{},
		},
	}

	// Execute the query
	res, err := esClient.Search(
		esClient.Search.WithIndex("userlogs"),
		esClient.Search.WithBody(bytes.NewReader(mustEncodeJSON(query))),
		esClient.Search.WithSize(request.Limit),
		esClient.Search.WithFrom(request.Offset),
		esClient.Search.WithSort("timestamp:desc"),
	)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.IsError() {
		return nil, fmt.Errorf("elasticsearch error: %s", res.String())
	}

	// Parse the response
	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return nil, err
	}

	response := parseESLogs(result, request.Limit, request.Offset)
	return json.Marshal(response)
}

// getLogByIdFromElasticsearch retrieves a specific log by its ID
func getLogByIdFromElasticsearch(request models.GetLogByIdRequest) ([]byte, error) {
	log.Printf("Getting log by ID: %s", request.LogID)

	// Get document by ID
	res, err := esClient.Get(
		"userlogs",
		request.LogID,
		esClient.Get.WithPretty(),
	)
	if err != nil {
		log.Printf("Error getting log by ID %s: %v", request.LogID, err)
		return nil, err
	}
	defer res.Body.Close()

	if res.IsError() {
		if res.StatusCode == 404 {
			log.Printf("Log not found with ID: %s", request.LogID)
			return json.Marshal(models.ErrorResponse{
				Status:    "error",
				Message:   "Log not found",
				Code:      "NOT_FOUND",
				Timestamp: time.Now(),
			})
		}
		log.Printf("Elasticsearch error for log ID %s: %s", request.LogID, res.String())
		return nil, fmt.Errorf("elasticsearch error: %s", res.String())
	}

	// Parse the response
	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		log.Printf("Error parsing response for log ID %s: %v", request.LogID, err)
		return nil, err
	}

	log.Printf("Raw Elasticsearch response for log ID %s: %+v", request.LogID, result)

	// Use the improved parseESLogs function that handles both search and single document responses
	response := parseESLogs(result, 1, 0)
	log.Printf("Successfully built response for log ID %s with %d logs", request.LogID, len(response.Data))

	log.Printf("Successfully retrieved log with ID: %s", request.LogID)
	return json.Marshal(response)
}

// searchLogsFromElasticsearch searches logs with filters
func searchLogsFromElasticsearch(request models.SearchLogsRequest) ([]byte, error) {
	log.Printf("Building search query for request with limit: %d, offset: %d", request.Limit, request.Offset)

	// Build query with filters
	query := buildSearchQuery(request)
	queryJSON, _ := json.Marshal(query)
	log.Printf("Elasticsearch query: %s", string(queryJSON))

	// Execute the query
	res, err := esClient.Search(
		esClient.Search.WithIndex("userlogs"),
		esClient.Search.WithBody(bytes.NewReader(mustEncodeJSON(query))),
		esClient.Search.WithSize(request.Limit),
		esClient.Search.WithFrom(request.Offset),
		esClient.Search.WithSort("timestamp:desc"),
	)
	if err != nil {
		log.Printf("Error executing Elasticsearch search: %v", err)
		return nil, err
	}
	defer res.Body.Close()

	if res.IsError() {
		log.Printf("Elasticsearch returned error: %s", res.String())
		return nil, fmt.Errorf("elasticsearch error: %s", res.String())
	}

	log.Printf("Elasticsearch search successful - Status: %d", res.StatusCode)

	// Parse the response
	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		log.Printf("Error parsing Elasticsearch response: %v", err)
		return nil, err
	}

	// Log raw response structure
	if hits, ok := result["hits"].(map[string]interface{}); ok {
		if total, ok := hits["total"].(map[string]interface{}); ok {
			if value, ok := total["value"].(float64); ok {
				log.Printf("Elasticsearch found %d total documents", int(value))
			}
		}
		if hitList, ok := hits["hits"].([]interface{}); ok {
			log.Printf("Elasticsearch returned %d documents in this page", len(hitList))
		}
	}

	// Use the improved parseESLogs function for consistent response format
	response := parseESLogs(result, request.Limit, request.Offset)
	response.Message = "Logs searched successfully"

	log.Printf("Parsed response - Total: %d, Data count: %d", response.Total, len(response.Data))

	// Convert response to JSON
	responseJSON, err := json.Marshal(response)
	if err != nil {
		log.Printf("Error marshaling response to JSON: %v", err)
		return nil, err
	}

	log.Printf("Search completed successfully")
	return responseJSON, nil
}

// buildSearchQuery builds a query for log search with filters
func buildSearchQuery(request models.SearchLogsRequest) map[string]interface{} {
	log.Printf("Building search query with filters")
	mustClauses := []map[string]interface{}{}

	// Add filters based on provided parameters
	if request.UserID != nil {
		log.Printf("Adding UserID filter: %s", *request.UserID)
		mustClauses = append(mustClauses, map[string]interface{}{
			"term": map[string]interface{}{
				"userId": *request.UserID,
			},
		})
	}

	if request.Source != nil {
		log.Printf("Adding Source filter: %s", *request.Source)
		mustClauses = append(mustClauses, map[string]interface{}{
			"term": map[string]interface{}{
				"source": *request.Source,
			},
		})
	}

	// Add time range filter if provided
	if request.TimeRange != nil {
		log.Printf("Adding TimeRange filter: %s to %s",
			request.TimeRange.StartTime.Format(time.RFC3339),
			request.TimeRange.EndTime.Format(time.RFC3339))
		rangeFilter := map[string]interface{}{
			"range": map[string]interface{}{
				"timestamp": map[string]interface{}{
					"gte": request.TimeRange.StartTime.Format(time.RFC3339),
					"lte": request.TimeRange.EndTime.Format(time.RFC3339),
				},
			},
		}
		mustClauses = append(mustClauses, rangeFilter)
	}

	// If no filters, return match_all
	if len(mustClauses) == 0 {
		log.Printf("No filters applied - using match_all query")
		return map[string]interface{}{
			"query": map[string]interface{}{
				"match_all": map[string]interface{}{},
			},
		}
	}

	log.Printf("Applied %d filters to search query", len(mustClauses))
	return map[string]interface{}{
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": mustClauses,
			},
		},
	}
}

// mustEncodeJSON encodes JSON and panics on error (for internal use)
func mustEncodeJSON(v interface{}) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

// pushToThreatAnalyzer asynchronously pushes a log to the ThreatAnalyzer for analysis
func pushToThreatAnalyzer(nc *nats.Conn, userLog models.UserLog, logID string) {
	// Create LogWrapper for ThreatAnalyzer
	logWrapper := models.LogWrapper{
		LogID:   logID,
		UserLog: userLog,
	}

	// Marshal the log wrapper to JSON
	jsonData, err := json.Marshal(logWrapper)
	if err != nil {
		log.Printf("Error marshaling log for ThreatAnalyzer: %v", err)
		return
	}

	// Publish to log.analyse topic (no reply expected)
	err = nc.Publish("log.analyse", jsonData)
	if err != nil {
		log.Printf("Error publishing log to ThreatAnalyzer: %v", err)
		return
	}

	log.Printf("Successfully pushed log %s to ThreatAnalyzer for analysis", logID)
}
