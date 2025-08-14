package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	models "cybersecuritysystem/common"
)

// 1. Brute Force Login + File Access (Credential Stuffing)
// Multiple loginFailed followed by loginSuccess + access to sensitive files.
func detectBruteForceLoginWithFileAccess(logWrapper models.LogWrapper) error {
	log.Printf("DEBUG: detectBruteForceLoginWithFileAccess called for user: %s, action: %s", logWrapper.UserID, logWrapper.Action)

	// Only process file access actions
	if logWrapper.Action != "file_access" {
		log.Printf("DEBUG: Skipping brute force detection - action is %s, not file_access", logWrapper.Action)
		return nil
	}

	log.Printf("DEBUG: Processing file access for user: %s, file: %v", logWrapper.UserID, logWrapper.FileName)

	// Get last 20 logs for this user from the given timestamp
	logs, err := getUserLogs(logWrapper.UserID, logWrapper.Timestamp, 20)
	if err != nil {
		log.Printf("Error getting user logs: %v", err)
		return err
	}

	log.Printf("DEBUG: Retrieved %d logs for user %s", len(logs), logWrapper.UserID)

	// Check for brute force pattern: multiple loginFailed followed by loginSuccess + file access
	if isBruteForcePattern(logs) {
		log.Printf("DEBUG: Brute force pattern detected for user: %s", logWrapper.UserID)

		// Create threat log
		fileName := ""
		if logWrapper.FileName != nil {
			fileName = *logWrapper.FileName
		}

		// Get database query if available
		databaseQuery := ""
		if logWrapper.DatabaseQuery != nil {
			databaseQuery = *logWrapper.DatabaseQuery
		}

		threatLog := Threat{
			ID:            logWrapper.LogID,
			Timestamp:     logWrapper.Timestamp,
			UserID:        logWrapper.UserID,
			IPAddress:     logWrapper.IPAddress,
			Action:        logWrapper.Action,
			FileName:      fileName,
			DatabaseQuery: databaseQuery,
			ThreatType:    ThreatTypeCredentialStuffing,
			Severity:      SeverityCritical,
		}

		log.Printf("DEBUG: Creating threat log: %+v", threatLog)

		// Index threat log in Elasticsearch
		data, err := json.Marshal(threatLog)
		if err != nil {
			log.Printf("DEBUG: Error marshaling threat log: %v", err)
			return err
		}
		res, err := esClient.Index(
			"threats",
			bytes.NewReader(data),
			esClient.Index.WithDocumentID(logWrapper.LogID),
			esClient.Index.WithRefresh("true"),
		)
		if err != nil {
			log.Printf("DEBUG: Error indexing threat to Elasticsearch: %v", err)
			return err
		}
		defer res.Body.Close()
		if res.IsError() {
			log.Printf("DEBUG: Elasticsearch error indexing threat: %s", res.String())
			return fmt.Errorf("elasticsearch error: %s", res.String())
		}
		log.Printf("Brute force credential stuffing threat detected and logged: %s", logWrapper.LogID)
	} else {
		log.Printf("DEBUG: No brute force pattern detected for user: %s", logWrapper.UserID)
	}
	return nil
}

// 2. Failed Login + Database Modification (Privilege Escalation)
// loginFailed + database modification (DELETE/INSERT) within 5 minutes.
func detectPrivilegeEscalation(logWrapper models.LogWrapper) error {
	log.Printf("DEBUG: detectPrivilegeEscalation called for user: %s, action: %s", logWrapper.UserID, logWrapper.Action)

	// Only process login_failed actions
	if logWrapper.Action != "login_failed" {
		log.Printf("DEBUG: Skipping privilege escalation detection - action is %s, not login_failed", logWrapper.Action)
		return nil
	}

	log.Printf("DEBUG: Processing login_failed for user: %s", logWrapper.UserID)

	// Get recent logs to check for database modification within 5 minutes
	logs, err := getUserLogs(logWrapper.UserID, logWrapper.Timestamp, 10)
	if err != nil {
		log.Printf("Error getting user logs for privilege escalation check: %v", err)
		return err
	}

	// Check for database modification within 5 minutes
	if hasRecentDatabaseModification(logs, logWrapper.Timestamp, 5*time.Minute) {
		// Create threat log
		fileName := ""
		if logWrapper.FileName != nil {
			fileName = *logWrapper.FileName
		}

		// Get database query if available
		databaseQuery := ""
		if logWrapper.DatabaseQuery != nil {
			databaseQuery = *logWrapper.DatabaseQuery
		}

		threatLog := Threat{
			ID:            logWrapper.LogID,
			Timestamp:     logWrapper.Timestamp,
			UserID:        logWrapper.UserID,
			IPAddress:     logWrapper.IPAddress,
			Action:        logWrapper.Action,
			FileName:      fileName,
			DatabaseQuery: databaseQuery,
			ThreatType:    ThreatTypePrivilegeEscalation,
			Severity:      SeverityCritical,
		}

		log.Printf("DEBUG: Creating privilege escalation threat: %+v", threatLog)

		// Index threat log in Elasticsearch
		data, err := json.Marshal(threatLog)
		if err != nil {
			return err
		}
		res, err := esClient.Index(
			"threats",
			bytes.NewReader(data),
			esClient.Index.WithDocumentID(logWrapper.LogID),
			esClient.Index.WithRefresh("true"),
		)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.IsError() {
			return fmt.Errorf("elasticsearch error: %s", res.String())
		}
		log.Printf("Privilege escalation threat detected and logged: %s", logWrapper.LogID)
	}
	return nil
}

// 3. IP Address Change + Restricted File Access (Account Takeover)
// User logs in from two different IPs in 10 minutes + accesses a restricted file.
func detectAccountTakeover(logWrapper models.LogWrapper) error {
	// Only process file access actions
	if logWrapper.Action != "file_access" {
		return nil
	}

	// Check if accessing restricted files
	if !isRestrictedFile(logWrapper.FileName) {
		return nil
	}

	// Get recent logs to check for IP changes within 10 minutes
	logs, err := getUserLogs(logWrapper.UserID, logWrapper.Timestamp, 20)
	if err != nil {
		log.Printf("Error getting user logs for account takeover check: %v", err)
		return err
	}

	// Check for IP changes within 10 minutes
	if hasIPChangeInTimeWindow(logs, logWrapper.Timestamp, 10*time.Minute) {
		// Create threat log
		fileName := ""
		if logWrapper.FileName != nil {
			fileName = *logWrapper.FileName
		}

		// Get database query if available
		databaseQuery := ""
		if logWrapper.DatabaseQuery != nil {
			databaseQuery = *logWrapper.DatabaseQuery
		}

		threatLog := Threat{
			ID:            logWrapper.LogID,
			Timestamp:     logWrapper.Timestamp,
			UserID:        logWrapper.UserID,
			IPAddress:     logWrapper.IPAddress,
			Action:        logWrapper.Action,
			FileName:      fileName,
			DatabaseQuery: databaseQuery,
			ThreatType:    ThreatTypeAccountTakeover,
			Severity:      SeverityCritical,
		}

		// Index threat log in Elasticsearch
		data, err := json.Marshal(threatLog)
		if err != nil {
			return err
		}
		res, err := esClient.Index(
			"threats",
			bytes.NewReader(data),
			esClient.Index.WithDocumentID(logWrapper.LogID),
			esClient.Index.WithRefresh("true"),
		)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.IsError() {
			return fmt.Errorf("elasticsearch error: %s", res.String())
		}
		log.Printf("Account takeover threat detected and logged: %s", logWrapper.LogID)
	}
	return nil
}

// 4. Rapid File Access (Data Exfiltration)
// User accesses multiple restricted files within 30 seconds.
func detectDataExfiltration(logWrapper models.LogWrapper) error {
	// Only process file access actions
	if logWrapper.Action != "file_access" {
		return nil
	}

	// Check if accessing restricted files
	if !isRestrictedFile(logWrapper.FileName) {
		return nil
	}

	// Get recent logs to check for multiple restricted file accesses within 30 seconds
	logs, err := getUserLogs(logWrapper.UserID, logWrapper.Timestamp, 10)
	if err != nil {
		log.Printf("Error getting user logs for data exfiltration check: %v", err)
		return err
	}

	// Check for multiple restricted file accesses within 30 seconds
	if hasRapidRestrictedFileAccess(logs, logWrapper.Timestamp, 30*time.Second) {
		// Create threat log
		fileName := ""
		if logWrapper.FileName != nil {
			fileName = *logWrapper.FileName
		}

		// Get database query if available
		databaseQuery := ""
		if logWrapper.DatabaseQuery != nil {
			databaseQuery = *logWrapper.DatabaseQuery
		}

		threatLog := Threat{
			ID:            logWrapper.LogID,
			Timestamp:     logWrapper.Timestamp,
			UserID:        logWrapper.UserID,
			IPAddress:     logWrapper.IPAddress,
			Action:        logWrapper.Action,
			FileName:      fileName,
			DatabaseQuery: databaseQuery,
			ThreatType:    ThreatTypeDataExfiltration,
			Severity:      SeverityCritical,
		}

		// Index threat log in Elasticsearch
		data, err := json.Marshal(threatLog)
		if err != nil {
			return err
		}
		res, err := esClient.Index(
			"threats",
			bytes.NewReader(data),
			esClient.Index.WithDocumentID(logWrapper.LogID),
			esClient.Index.WithRefresh("true"),
		)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.IsError() {
			return fmt.Errorf("elasticsearch error: %s", res.String())
		}
		log.Printf("Data exfiltration threat detected and logged: %s", logWrapper.LogID)
	}
	return nil
}

// 5. Off-Hours File Access (Insider Threat)
// File access occurs outside business hours (e.g., 2 AM - 5 AM IST).
func detectOffHoursFileAccess(logWrapper models.LogWrapper) error {
	// Convert UTC time to IST (UTC+5:30) manually
	istOffset := 5*time.Hour + 30*time.Minute // IST is UTC+5:30
	istTime := logWrapper.Timestamp.Add(istOffset)
	hour := istTime.Hour()

	log.Printf("DEBUG: detectOffHoursFileAccess - UTC time: %s, IST time: %s, IST hour: %d",
		logWrapper.Timestamp.Format(time.RFC3339),
		istTime.Format("2006-01-02 15:04:05"),
		hour)

	if logWrapper.Action == "file_access" && (hour >= 2 && hour < 5) && isRestrictedFile(logWrapper.FileName) {
		// Create threat log
		fileName := ""
		if logWrapper.FileName != nil {
			fileName = *logWrapper.FileName
		}

		// Get database query if available
		databaseQuery := ""
		if logWrapper.DatabaseQuery != nil {
			databaseQuery = *logWrapper.DatabaseQuery
		}

		threatLog := Threat{
			ID:            logWrapper.LogID,
			Timestamp:     logWrapper.Timestamp,
			UserID:        logWrapper.UserID,
			IPAddress:     logWrapper.IPAddress,
			Action:        logWrapper.Action,
			FileName:      fileName,
			DatabaseQuery: databaseQuery,
			ThreatType:    ThreatTypeInsiderThreat,
			Severity:      SeverityHigh,
		}

		// Index threat log in Elasticsearch
		data, err := json.Marshal(threatLog)
		if err != nil {
			return err
		}
		res, err := esClient.Index(
			"threats",
			bytes.NewReader(data),
			esClient.Index.WithDocumentID(logWrapper.LogID),
			esClient.Index.WithRefresh("true"),
		)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.IsError() {
			return fmt.Errorf("elasticsearch error: %s", res.String())
		}
		log.Printf("Off-hours file access threat detected and logged: %s", logWrapper.LogID)
	}
	return nil
}

// 6. Off-Hours Database Query (Insider Threat)
// Database queries occur outside business hours (e.g., 2 AM - 5 AM IST).
func detectOffHoursDatabaseQuery(logWrapper models.LogWrapper) error {
	// Convert UTC time to IST (UTC+5:30) manually
	istOffset := 5*time.Hour + 30*time.Minute // IST is UTC+5:30
	istTime := logWrapper.Timestamp.Add(istOffset)
	hour := istTime.Hour()

	log.Printf("DEBUG: detectOffHoursDatabaseQuery - UTC time: %s, IST time: %s, IST hour: %d",
		logWrapper.Timestamp.Format(time.RFC3339),
		istTime.Format("2006-01-02 15:04:05"),
		hour)

	if logWrapper.Action == "database_query" && (hour >= 2 && hour < 5) {
		log.Printf("DEBUG: Off-hours database query detected - IST hour: %d (between 2 AM and 5 AM)", hour)

		// Create threat log
		fileName := ""
		if logWrapper.FileName != nil {
			fileName = *logWrapper.FileName
		}

		// Get database query if available
		databaseQuery := ""
		if logWrapper.DatabaseQuery != nil {
			databaseQuery = *logWrapper.DatabaseQuery
		}

		threatLog := Threat{
			ID:            logWrapper.LogID,
			Timestamp:     logWrapper.Timestamp,
			UserID:        logWrapper.UserID,
			IPAddress:     logWrapper.IPAddress,
			Action:        logWrapper.Action,
			FileName:      fileName,
			DatabaseQuery: databaseQuery,
			ThreatType:    ThreatTypeInsiderThreat,
			Severity:      SeverityMedium,
		}

		// Index threat log in Elasticsearch
		data, err := json.Marshal(threatLog)
		if err != nil {
			return err
		}
		res, err := esClient.Index(
			"threats",
			bytes.NewReader(data),
			esClient.Index.WithDocumentID(logWrapper.LogID),
			esClient.Index.WithRefresh("true"),
		)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.IsError() {
			return fmt.Errorf("elasticsearch error: %s", res.String())
		}
		log.Printf("Off-hours database query threat detected and logged: %s", logWrapper.LogID)
	} else {
		log.Printf("DEBUG: No off-hours database query threat - Action: %s, IST hour: %d", logWrapper.Action, hour)
	}
	return nil
}

// Helper functions

// getUserLogs retrieves logs for a specific user from Elasticsearch
func getUserLogs(userID string, timestamp time.Time, limit int) ([]models.UserLog, error) {
	log.Printf("DEBUG: getUserLogs called - UserID: %s, Timestamp: %s, Limit: %d",
		userID, timestamp.Format(time.RFC3339), limit)

	// Create query to get logs for this user before the given timestamp
	query := map[string]interface{}{
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": []map[string]interface{}{
					{
						"term": map[string]interface{}{
							"userId": userID,
						},
					},
					{
						"range": map[string]interface{}{
							"timestamp": map[string]interface{}{
								"lte": timestamp.Format(time.RFC3339),
							},
						},
					},
				},
			},
		},
		"sort": []map[string]interface{}{
			{
				"timestamp": map[string]interface{}{
					"order": "desc",
				},
			},
		},
		"size": limit,
	}

	queryJSON, err := json.Marshal(query)
	if err != nil {
		log.Printf("DEBUG: Error marshaling query: %v", err)
		return nil, err
	}

	log.Printf("DEBUG: Elasticsearch query: %s", string(queryJSON))

	res, err := esClient.Search(
		esClient.Search.WithIndex("userlogs"),
		esClient.Search.WithBody(bytes.NewReader(queryJSON)),
	)
	if err != nil {
		log.Printf("DEBUG: Error calling Elasticsearch: %v", err)
		return nil, err
	}
	defer res.Body.Close()

	if res.IsError() {
		log.Printf("DEBUG: Elasticsearch search error: %s", res.String())
		return nil, fmt.Errorf("elasticsearch search error: %s", res.String())
	}

	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		log.Printf("DEBUG: Error decoding Elasticsearch response: %v", err)
		return nil, err
	}

	hits := result["hits"].(map[string]interface{})
	total := hits["total"].(map[string]interface{})["value"].(float64)
	hitsArray := hits["hits"].([]interface{})

	log.Printf("DEBUG: Elasticsearch returned %d hits out of %v total", len(hitsArray), total)

	var logs []models.UserLog
	for i, hit := range hitsArray {
		hitMap := hit.(map[string]interface{})
		source := hitMap["_source"].(map[string]interface{})

		// Parse timestamp (RFC3339 format)
		timestampStr := source["timestamp"].(string)
		timestamp, err := time.Parse(time.RFC3339, timestampStr)
		if err != nil {
			log.Printf("Error parsing timestamp: %v", err)
			continue
		}

		userLog := models.UserLog{
			Timestamp: timestamp,
			UserID:    source["userId"].(string),
			IPAddress: source["ipAddress"].(string),
			Action:    source["action"].(string),
		}

		// Handle optional fields
		if fileName, ok := source["fileName"].(string); ok && fileName != "" {
			userLog.FileName = &fileName
		}
		if dbQuery, ok := source["databaseQuery"].(string); ok && dbQuery != "" {
			userLog.DatabaseQuery = &dbQuery
		}

		log.Printf("DEBUG: Parsed log %d: User=%s, Action=%s, Time=%s",
			i, userLog.UserID, userLog.Action, userLog.Timestamp.Format(time.RFC3339))

		logs = append(logs, userLog)
	}

	log.Printf("DEBUG: getUserLogs returning %d logs", len(logs))
	return logs, nil
}

// isBruteForcePattern checks if the logs show a brute force pattern
func isBruteForcePattern(logs []models.UserLog) bool {
	log.Printf("DEBUG: isBruteForcePattern called with %d logs", len(logs))

	if len(logs) < 4 { // Need at least 3 failed + 1 successful login
		log.Printf("DEBUG: Not enough logs for brute force pattern (need 4+, got %d)", len(logs))
		return false
	}

	totalFailures := 0
	foundSuccessfulLogin := false
	foundFileAccess := false
	timeWindow := 30 * time.Minute // 30-minute window for the attack

	log.Printf("DEBUG: Analyzing logs for brute force pattern...")

	// Check from most recent to oldest
	for i := 0; i < len(logs); i++ {
		userLog := logs[i]
		log.Printf("DEBUG: Log %d: User=%s, Action=%s, Time=%s", i, userLog.UserID, userLog.Action, userLog.Timestamp.Format(time.RFC3339))

		if userLog.Action == "login_failed" {
			totalFailures++
			log.Printf("DEBUG: Found login_failed, total failures: %d", totalFailures)
		} else if userLog.Action == "login_success" && totalFailures >= 3 {
			// Check if this success is within reasonable time of failures
			if i > 0 {
				timeDiff := logs[0].Timestamp.Sub(userLog.Timestamp)
				log.Printf("DEBUG: Found loginSuccess after %d failures, time diff: %v", totalFailures, timeDiff)
				if timeDiff <= timeWindow {
					foundSuccessfulLogin = true
					log.Printf("DEBUG: loginSuccess is within time window")
				} else {
					log.Printf("DEBUG: loginSuccess is outside time window (%v > %v)", timeDiff, timeWindow)
				}
			} else {
				foundSuccessfulLogin = true
				log.Printf("DEBUG: Found loginSuccess (first log)")
			}
		} else if userLog.Action == "file_access" && foundSuccessfulLogin {
			// Check if file access is to sensitive files
			log.Printf("DEBUG: Checking file access: %v", userLog.FileName)
			if isRestrictedFile(userLog.FileName) {
				foundFileAccess = true
				log.Printf("DEBUG: Found restricted file access")
				break
			} else {
				log.Printf("DEBUG: File access is not to restricted file")
			}
		}
	}

	log.Printf("DEBUG: Brute force pattern result - Failures: %d, Success: %v, FileAccess: %v",
		totalFailures, foundSuccessfulLogin, foundFileAccess)

	return foundSuccessfulLogin && foundFileAccess
}

// isRestrictedFile checks if the file being accessed is restricted/sensitive
func isRestrictedFile(fileName *string) bool {
	log.Printf("DEBUG: isRestrictedFile called with fileName: %v", fileName)

	if fileName == nil {
		log.Printf("DEBUG: fileName is nil, returning false")
		return false
	}

	restrictedPatterns := []string{
		"/secure/",
		"/confidential/",
		"/db_dump",
		"payroll",
		"design.pdf",
		"system.log",
	}

	fileNameStr := *fileName
	log.Printf("DEBUG: Checking fileName '%s' against %d restricted patterns", fileNameStr, len(restrictedPatterns))

	for _, pattern := range restrictedPatterns {
		if strings.Contains(fileNameStr, pattern) {
			log.Printf("DEBUG: File '%s' matches restricted pattern '%s'", fileNameStr, pattern)
			return true
		}
	}

	log.Printf("DEBUG: File '%s' does not match any restricted patterns", fileNameStr)
	return false
}

// isModificationQuery checks if the database query is a modification (INSERT/DELETE)
func isModificationQuery(dbQuery *string) bool {
	if dbQuery == nil {
		return false
	}

	query := strings.ToUpper(*dbQuery)
	return strings.Contains(query, "INSERT") || strings.Contains(query, "DELETE")
}

// hasIPChangeInTimeWindow checks if user logged in from different IPs within time window
func hasIPChangeInTimeWindow(logs []models.UserLog, currentTime time.Time, timeWindow time.Duration) bool {
	ipAddresses := make(map[string]bool)

	for _, log := range logs {
		timeDiff := currentTime.Sub(log.Timestamp)
		if timeDiff <= timeWindow && (log.Action == "login_success" || log.Action == "login_failed") {
			ipAddresses[log.IPAddress] = true
		}
	}

	return len(ipAddresses) >= 2
}

// hasRapidRestrictedFileAccess checks for multiple restricted file accesses within time window
func hasRapidRestrictedFileAccess(logs []models.UserLog, currentTime time.Time, timeWindow time.Duration) bool {
	restrictedFiles := make(map[string]bool)

	for _, log := range logs {
		if log.Action == "file_access" && isRestrictedFile(log.FileName) {
			timeDiff := currentTime.Sub(log.Timestamp)
			if timeDiff <= timeWindow {
				fileName := ""
				if log.FileName != nil {
					fileName = *log.FileName
				}
				restrictedFiles[fileName] = true
			}
		}
	}

	return len(restrictedFiles) >= 2
}

// hasRecentDatabaseModification checks if there was a database modification within the time window
func hasRecentDatabaseModification(logs []models.UserLog, currentTime time.Time, timeWindow time.Duration) bool {
	for _, log := range logs {
		if log.Action == "database_query" && isModificationQuery(log.DatabaseQuery) {
			timeDiff := currentTime.Sub(log.Timestamp)
			if timeDiff <= timeWindow {
				return true
			}
		}
	}
	return false
}

// Threat retrieval functions

// getAllThreatsFromElasticsearch retrieves all threats from Elasticsearch
func getAllThreatsFromElasticsearch(request GetAllThreatsRequest) ([]byte, error) {
	// Create query to get all threats with pagination
	query := map[string]interface{}{
		"query": map[string]interface{}{
			"match_all": map[string]interface{}{},
		},
		"from": request.Offset,
		"size": request.Limit,
	}

	queryJSON, err := json.Marshal(query)
	if err != nil {
		return nil, err
	}

	res, err := esClient.Search(
		esClient.Search.WithIndex("threats"),
		esClient.Search.WithBody(bytes.NewReader(queryJSON)),
	)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.IsError() {
		return nil, fmt.Errorf("elasticsearch search error: %s", res.String())
	}

	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return nil, err
	}

	hits := result["hits"].(map[string]interface{})
	total := int(hits["total"].(map[string]interface{})["value"].(float64))
	hitsArray := hits["hits"].([]interface{})

	var threats []Threat
	for _, hit := range hitsArray {
		hitMap := hit.(map[string]interface{})
		source := hitMap["_source"].(map[string]interface{})

		// Parse timestamp (try RFC3339 first, then CSV format for backward compatibility)
		timestampStr := source["timestamp"].(string)
		var timestamp time.Time

		// Try RFC3339 format first
		timestamp, err = time.Parse(time.RFC3339, timestampStr)
		if err != nil {
			// Try CSV format as fallback
			timestamp, err = time.Parse("2006-01-02 15:04:05", timestampStr)
			if err != nil {
				log.Printf("Error parsing timestamp: %v", err)
				continue
			}
		}

		threat := Threat{
			ID:         hitMap["_id"].(string),
			Timestamp:  timestamp,
			UserID:     source["user_id"].(string),
			IPAddress:  source["ip_address"].(string),
			Action:     source["action"].(string),
			ThreatType: source["threat_type"].(string),
			Severity:   source["severity"].(string),
		}

		// Handle optional fileName field
		if fileName, ok := source["file_name"].(string); ok && fileName != "" {
			threat.FileName = fileName
		}

		// Handle optional databaseQuery field
		if databaseQuery, ok := source["database_query"].(string); ok && databaseQuery != "" {
			threat.DatabaseQuery = databaseQuery
		}

		threats = append(threats, threat)
	}

	response := ThreatsResponse{
		Status:    "success",
		Message:   "Threats retrieved successfully",
		Data:      threats,
		Total:     total,
		Limit:     request.Limit,
		Offset:    request.Offset,
		Timestamp: time.Now(),
	}

	return json.Marshal(response)
}

// getThreatByIdFromElasticsearch retrieves a specific threat by ID from Elasticsearch
func getThreatByIdFromElasticsearch(request GetThreatByIdRequest) ([]byte, error) {
	res, err := esClient.Get("threats", request.ThreatID)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.IsError() {
		if res.StatusCode == 404 {
			response := ThreatsResponse{
				Status:    "error",
				Message:   "Threat not found",
				Timestamp: time.Now(),
			}
			return json.Marshal(response)
		}
		return nil, fmt.Errorf("elasticsearch get error: %s", res.String())
	}

	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return nil, err
	}

	source := result["_source"].(map[string]interface{})

	// Parse timestamp (try RFC3339 first, then CSV format for backward compatibility)
	timestampStr := source["timestamp"].(string)
	var timestamp time.Time

	// Try RFC3339 format first
	timestamp, err = time.Parse(time.RFC3339, timestampStr)
	if err != nil {
		// Try CSV format as fallback
		timestamp, err = time.Parse("2006-01-02 15:04:05", timestampStr)
		if err != nil {
			return nil, fmt.Errorf("error parsing timestamp: %v", err)
		}
	}

	threat := Threat{
		ID:         request.ThreatID,
		Timestamp:  timestamp,
		UserID:     source["user_id"].(string),
		IPAddress:  source["ip_address"].(string),
		Action:     source["action"].(string),
		ThreatType: source["threat_type"].(string),
		Severity:   source["severity"].(string),
	}

	// Handle optional fileName field
	if fileName, ok := source["file_name"].(string); ok && fileName != "" {
		threat.FileName = fileName
	}

	// Handle optional databaseQuery field
	if databaseQuery, ok := source["database_query"].(string); ok && databaseQuery != "" {
		threat.DatabaseQuery = databaseQuery
	}

	response := ThreatsResponse{
		Status:    "success",
		Message:   "Threat retrieved successfully",
		Data:      threat,
		Total:     1,
		Limit:     request.Limit,
		Offset:    request.Offset,
		Timestamp: time.Now(),
	}

	return json.Marshal(response)
}

// searchThreatsFromElasticsearch searches threats with filters from Elasticsearch
func searchThreatsFromElasticsearch(request SearchThreatsRequest) ([]byte, error) {
	// Build the query with filters
	mustClauses := []map[string]interface{}{}

	// Add time range filter if provided
	if request.TimeRange != nil {
		mustClauses = append(mustClauses, map[string]interface{}{
			"range": map[string]interface{}{
				"timestamp": map[string]interface{}{
					"gte": request.TimeRange.StartTime.Format(time.RFC3339),
					"lte": request.TimeRange.EndTime.Format(time.RFC3339),
				},
			},
		})
	}

	// Add user ID filter if provided
	if request.UserID != nil {
		mustClauses = append(mustClauses, map[string]interface{}{
			"term": map[string]interface{}{
				"user_id": *request.UserID,
			},
		})
	}

	// Add threat type filter if provided
	if request.ThreatType != nil {
		mustClauses = append(mustClauses, map[string]interface{}{
			"term": map[string]interface{}{
				"threat_type": *request.ThreatType,
			},
		})
	}

	// Add severity filter if provided
	if request.Severity != nil {
		mustClauses = append(mustClauses, map[string]interface{}{
			"term": map[string]interface{}{
				"severity": *request.Severity,
			},
		})
	}

	query := map[string]interface{}{
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": mustClauses,
			},
		},
		"from": request.Offset,
		"size": request.Limit,
	}

	queryJSON, err := json.Marshal(query)
	if err != nil {
		return nil, err
	}

	res, err := esClient.Search(
		esClient.Search.WithIndex("threats"),
		esClient.Search.WithBody(bytes.NewReader(queryJSON)),
	)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.IsError() {
		return nil, fmt.Errorf("elasticsearch search error: %s", res.String())
	}

	var result map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		return nil, err
	}

	hits := result["hits"].(map[string]interface{})
	total := int(hits["total"].(map[string]interface{})["value"].(float64))
	hitsArray := hits["hits"].([]interface{})

	var threats []Threat
	for _, hit := range hitsArray {
		hitMap := hit.(map[string]interface{})
		source := hitMap["_source"].(map[string]interface{})

		// Parse timestamp (try RFC3339 first, then CSV format for backward compatibility)
		timestampStr := source["timestamp"].(string)
		var timestamp time.Time

		// Try RFC3339 format first
		timestamp, err = time.Parse(time.RFC3339, timestampStr)
		if err != nil {
			// Try CSV format as fallback
			timestamp, err = time.Parse("2006-01-02 15:04:05", timestampStr)
			if err != nil {
				log.Printf("Error parsing timestamp: %v", err)
				continue
			}
		}

		threat := Threat{
			ID:         hitMap["_id"].(string),
			Timestamp:  timestamp,
			UserID:     source["user_id"].(string),
			IPAddress:  source["ip_address"].(string),
			Action:     source["action"].(string),
			ThreatType: source["threat_type"].(string),
			Severity:   source["severity"].(string),
		}

		// Handle optional fileName field
		if fileName, ok := source["file_name"].(string); ok && fileName != "" {
			threat.FileName = fileName
		}

		// Handle optional databaseQuery field
		if databaseQuery, ok := source["database_query"].(string); ok && databaseQuery != "" {
			threat.DatabaseQuery = databaseQuery
		}

		threats = append(threats, threat)
	}

	response := ThreatsResponse{
		Status:    "success",
		Message:   "Threats searched successfully",
		Data:      threats,
		Total:     total,
		Limit:     request.Limit,
		Offset:    request.Offset,
		Timestamp: time.Now(),
	}

	return json.Marshal(response)
}
