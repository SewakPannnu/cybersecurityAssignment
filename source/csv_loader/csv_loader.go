package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// UserLog represents the log structure for API requests
// This matches the common models.UserLog structure
type UserLog struct {
	Timestamp     time.Time `json:"timestamp"`
	UserID        string    `json:"userId"`
	IPAddress     string    `json:"ipAddress"`
	Action        string    `json:"action"`
	FileName      *string   `json:"fileName,omitempty"`
	DatabaseQuery *string   `json:"databaseQuery,omitempty"`
}

// MarshalJSON customizes the JSON marshaling for UserLog to format timestamp correctly
func (u UserLog) MarshalJSON() ([]byte, error) {
	type UserLogAlias UserLog // Create alias to avoid infinite recursion

	// Format timestamp as RFC3339 format
	timestampStr := u.Timestamp.Format(time.RFC3339)

	// Create a temporary struct with string timestamp
	temp := struct {
		Timestamp     string  `json:"timestamp"`
		UserID        string  `json:"userId"`
		IPAddress     string  `json:"ipAddress"`
		Action        string  `json:"action"`
		FileName      *string `json:"fileName,omitempty"`
		DatabaseQuery *string `json:"databaseQuery,omitempty"`
	}{
		Timestamp:     timestampStr,
		UserID:        u.UserID,
		IPAddress:     u.IPAddress,
		Action:        u.Action,
		FileName:      u.FileName,
		DatabaseQuery: u.DatabaseQuery,
	}

	return json.Marshal(temp)
}

// CSVLoader handles loading and sending CSV data
type CSVLoader struct {
	apiURL       string
	client       *http.Client
	batchSize    int
	delay        time.Duration
	maxRetries   int
	retryDelay   time.Duration
	successCount int
	failureCount int
	skippedCount int
}

// NewCSVLoader creates a new CSV loader instance
func NewCSVLoader(apiURL string, batchSize int, delay time.Duration) *CSVLoader {
	return &CSVLoader{
		apiURL:       apiURL,
		client:       &http.Client{Timeout: 30 * time.Second},
		batchSize:    batchSize,
		delay:        delay,
		maxRetries:   3,
		retryDelay:   2 * time.Second,
		successCount: 0,
		failureCount: 0,
		skippedCount: 0,
	}
}

// checkAPIConnection verifies if the API is available
func (cl *CSVLoader) checkAPIConnection() error {
	resp, err := cl.client.Get(cl.apiURL + "/health")
	if err != nil {
		return fmt.Errorf("API health check failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("API health check returned status %d", resp.StatusCode)
	}

	return nil
}

// LoadAndSendCSV loads data from CSV file and sends it via POST requests
func (cl *CSVLoader) LoadAndSendCSV(filename string) error {
	// Check API connection first
	log.Printf("Checking API connection...")
	if err := cl.checkAPIConnection(); err != nil {
		log.Printf("Warning: API connection check failed: %v", err)
		log.Printf("Proceeding anyway, but requests may fail...")
	}

	// Open CSV file
	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("failed to open CSV file: %v", err)
	}
	defer file.Close()

	// Create CSV reader
	reader := csv.NewReader(file)

	// Read header
	header, err := reader.Read()
	if err != nil {
		return fmt.Errorf("failed to read CSV header: %v", err)
	}

	log.Printf("CSV Header: %v", header)

	// Process records one by one
	lineNum := 1 // Start from 1 since we already read the header
	totalProcessed := 0

	for {
		lineNum++
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Printf("Warning: Failed to read line %d: %v", lineNum, err)
			cl.skippedCount++
			continue
		}

		// Parse CSV record
		userLog, err := cl.parseCSVRecord(record, lineNum)
		if err != nil {
			log.Printf("Warning: Failed to parse line %d: %v", lineNum, err)
			cl.skippedCount++
			continue
		}

		totalProcessed++
		log.Printf("=== Processing Record %d (Line %d) ===", totalProcessed, lineNum)
		log.Printf("Timestamp: %s", userLog.Timestamp.Format("2006-01-02 15:04:05"))
		log.Printf("UserID: %s", userLog.UserID)
		log.Printf("IPAddress: %s", userLog.IPAddress)
		log.Printf("Action: %s", userLog.Action)
		if userLog.FileName != nil {
			log.Printf("FileName: %s", *userLog.FileName)
		}
		if userLog.DatabaseQuery != nil {
			log.Printf("DatabaseQuery: %s", *userLog.DatabaseQuery)
		}

		// Send single record with retry
		response, err := cl.sendSingleRecordWithRetry(userLog, totalProcessed)
		if err != nil {
			log.Printf("ERROR: Failed to send record %d after all retries: %v", totalProcessed, err)
			cl.failureCount++
		} else {
			log.Printf("SUCCESS: Record %d sent successfully", totalProcessed)
			log.Printf("RESPONSE: %s", response)
			cl.successCount++
		}

		// No delay - process records continuously

		// Continue processing all records (no limit)
	}

	// Print summary
	log.Printf("=== CSV Load Summary ===")
	log.Printf("Total records processed: %d", totalProcessed)
	log.Printf("Successfully sent: %d", cl.successCount)
	log.Printf("Failed to send: %d", cl.failureCount)
	log.Printf("Skipped (parse errors): %d", cl.skippedCount)
	if totalProcessed > 0 {
		log.Printf("Success rate: %.2f%%", float64(cl.successCount)/float64(totalProcessed)*100)
	}

	return nil
}

// sendBatchWithRetry sends a batch with retry logic
func (cl *CSVLoader) sendBatchWithRetry(records []UserLog, lineNum int) error {
	for i, record := range records {
		response, err := cl.sendSingleRecordWithRetry(record, i+1)
		if err != nil {
			log.Printf("Failed to send record %d after all retries: %v", i+1, err)
			cl.failureCount++
		} else {
			log.Printf("Batch record %d response: %s", i+1, response)
			cl.successCount++
		}
	}
	return nil
}

// sendSingleRecordWithRetry sends a single record with retry logic
func (cl *CSVLoader) sendSingleRecordWithRetry(record UserLog, recordIndex int) (string, error) {
	for attempt := 1; attempt <= cl.maxRetries; attempt++ {
		response, err := cl.sendSingleRecord(record)
		if err == nil {
			if attempt > 1 {
				log.Printf("Record %d sent successfully on attempt %d", recordIndex, attempt)
			}
			return response, nil
		}

		if attempt < cl.maxRetries {
			log.Printf("Attempt %d failed for record %d: %v. Retrying in %v...", attempt, recordIndex, err, cl.retryDelay)
			time.Sleep(cl.retryDelay)
		}
	}

	return "", fmt.Errorf("failed after %d attempts", cl.maxRetries)
}

// parseCSVRecord parses a single CSV record into a UserLog
func (cl *CSVLoader) parseCSVRecord(record []string, lineNum int) (UserLog, error) {
	if len(record) < 6 {
		return UserLog{}, fmt.Errorf("insufficient columns, expected 6, got %d", len(record))
	}

	// Parse timestamp
	timestamp, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(record[0]))
	if err != nil {
		return UserLog{}, fmt.Errorf("invalid timestamp format: %v", err)
	}

	// Extract fields
	userID := strings.TrimSpace(record[1])
	ipAddress := strings.TrimSpace(record[2])
	action := strings.TrimSpace(record[3])
	fileName := strings.TrimSpace(record[4])
	databaseQuery := strings.TrimSpace(record[5])

	// Create UserLog
	userLog := UserLog{
		Timestamp: timestamp,
		UserID:    userID,
		IPAddress: ipAddress,
		Action:    action,
	}

	// Set optional fields if not empty
	if fileName != "" {
		userLog.FileName = &fileName
	}
	if databaseQuery != "" {
		userLog.DatabaseQuery = &databaseQuery
	}

	return userLog, nil
}

// sendBatch sends a batch of UserLog records
func (cl *CSVLoader) sendBatch(records []UserLog) error {
	for i, record := range records {
		response, err := cl.sendSingleRecord(record)
		if err != nil {
			log.Printf("Failed to send record %d: %v", i+1, err)
			continue
		}
		log.Printf("Successfully sent record %d: %s - %s - %s", i+1, record.Timestamp.Format(time.RFC3339), record.UserID, record.Action)
		log.Printf("Record %d response: %s", i+1, response)
	}
	return nil
}

// sendSingleRecord sends a single UserLog record via POST
func (cl *CSVLoader) sendSingleRecord(record UserLog) (string, error) {
	// Marshal record to JSON
	jsonData, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("failed to marshal record: %v", err)
	}

	// Create POST request
	req, err := http.NewRequest("POST", cl.apiURL+"/api/logs", bytes.NewBuffer(jsonData))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := cl.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	// Read response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response body: %v", err)
	}

	// Check response status
	if resp.StatusCode != http.StatusCreated {
		return string(body), fmt.Errorf("unexpected status code %d: %s", resp.StatusCode, string(body))
	}

	return string(body), nil
}

func main() {
	// Configuration
	apiURL := "http://localhost:8080"
	csvFile := "raw_logs_input[75].csv"
	batchSize := 10
	delay := 0 * time.Millisecond // No delay - process continuously

	// Create CSV loader
	loader := NewCSVLoader(apiURL, batchSize, delay)

	log.Printf("Starting CSV data load from %s to %s", csvFile, apiURL)
	log.Printf("Processing all records continuously (no delay)")
	log.Printf("Max retries: %d, Retry delay: %v", loader.maxRetries, loader.retryDelay)

	// Load and send CSV data
	if err := loader.LoadAndSendCSV(csvFile); err != nil {
		log.Fatalf("Failed to load and send CSV: %v", err)
	}

	log.Printf("CSV data load completed successfully")
}
