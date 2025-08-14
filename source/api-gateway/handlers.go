package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	models "cybersecuritysystem/common"

	"github.com/gorilla/mux"
	"github.com/nats-io/nats.go"
)

type LogHandler struct {
	nc *nats.Conn
}

// NewLogHandler creates a new log handler instance
func NewLogHandler() *LogHandler {
	// Connect to NATS with optimized settings for concurrent requests
	nc, err := nats.Connect(nats.DefaultURL,
		nats.MaxReconnects(5),
		nats.ReconnectWait(time.Second),
		nats.Timeout(10*time.Second),
	)
	if err != nil {
		log.Fatalf("Failed to connect to NATS: %v", err)
	}

	// Set connection options for better concurrency
	nc.SetClosedHandler(func(conn *nats.Conn) {
		log.Printf("NATS connection closed")
	})
	nc.SetDisconnectHandler(func(conn *nats.Conn) {
		log.Printf("NATS connection disconnected")
	})
	nc.SetReconnectHandler(func(conn *nats.Conn) {
		log.Printf("NATS connection reconnected")
	})

	return &LogHandler{
		nc: nc,
	}
}

// UserLog represents the log structure
type UserLog struct {
	Timestamp     time.Time `json:"timestamp"`
	UserID        string    `json:"userId"`
	IPAddress     string    `json:"ipAddress"`
	Action        string    `json:"action"`
	FileName      *string   `json:"fileName,omitempty"`
	DatabaseQuery *string   `json:"databaseQuery,omitempty"`
}

// CreateLog handles POST /api/logs request
func (h *LogHandler) CreateLog(w http.ResponseWriter, r *http.Request) {
	// Parse the request body
	var userLog UserLog
	if err := json.NewDecoder(r.Body).Decode(&userLog); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Validate required fields
	if userLog.UserID == "" || userLog.IPAddress == "" || userLog.Action == "" {
		http.Error(w, "Missing required fields: userId, ipAddress, action", http.StatusBadRequest)
		return
	}

	// Set timestamp if not provided
	if userLog.Timestamp.IsZero() {
		userLog.Timestamp = time.Now()
	}

	// Create log request for NATS
	logRequest := struct {
		Type string  `json:"type"`
		Data UserLog `json:"data"`
	}{
		Type: "log.create",
		Data: userLog,
	}

	// Send to NATS topic using request-reply pattern
	jsonData, err := json.Marshal(logRequest)
	if err != nil {
		log.Printf("Failed to marshal log request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	reply, err := h.nc.Request("logs.create", jsonData, 4*time.Second)
	if err != nil {
		log.Printf("Failed to send log to NATS: %v", err)
		http.Error(w, "Internal server error", http.StatusServiceUnavailable)
		return
	}
	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	w.Write(reply.Data)
}

// Function to add pagination to the response
func addPagination(defaultLimit int, defaultOffset int, r *http.Request) (int, int) {
	// Parse query parameters
	limitStr := r.URL.Query().Get("limit")
	offsetStr := r.URL.Query().Get("offset")

	//Pagination
	limit := defaultLimit
	offset := defaultOffset

	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	if offsetStr != "" {
		if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 {
			offset = o
		}
	}
	return limit, offset
}

// GetAllLogs handles GET /api/logs request
func (h *LogHandler) GetAllLogs(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	limit, offset := addPagination(10, 0, r)

	// Create request for NATS using proper model
	request := models.GetAllLogsRequest{
		Type:   "logs.getAll",
		Limit:  limit,
		Offset: offset,
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		log.Printf("Failed to marshal getAll request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	reply, err := h.nc.Request("logs.getAll", jsonData, 4*time.Second)
	if err != nil {
		log.Printf("Failed to get logs: %v", err)
		http.Error(w, "Internal server error", http.StatusServiceUnavailable)
		return
	}
	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	w.Write(reply.Data)
}

// GetLogById handles GET /api/logs/{logId} request
func (h *LogHandler) GetLogById(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	logID := vars["logId"]

	if logID == "" {
		http.Error(w, "Log ID is required", http.StatusBadRequest)
		return
	}

	limit, offset := addPagination(1, 0, r)

	// Create request for NATS
	request := struct {
		Type   string `json:"type"`
		LogID  string `json:"logId"`
		Limit  int    `json:"limit"`
		Offset int    `json:"offset"`
	}{
		Type:   "logs.getById",
		LogID:  logID,
		Limit:  limit,
		Offset: offset,
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		log.Printf("Failed to marshal getById request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	reply, err := h.nc.Request("logs.getById", jsonData, 10*time.Second)
	if err != nil {
		log.Printf("Failed to get log by ID: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	w.Write(reply.Data)
}

// SearchLogs handles GET /api/logs/search request
func (h *LogHandler) SearchLogs(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	userID := r.URL.Query().Get("userId")
	source := r.URL.Query().Get("source")
	startTimeStr := r.URL.Query().Get("startTime")
	endTimeStr := r.URL.Query().Get("endTime")

	limit, offset := addPagination(10, 0, r)

	// Parse time range if provided - both startTime and endTime must be provided together
	var timeRange *struct {
		StartTime time.Time `json:"startTime"`
		EndTime   time.Time `json:"endTime"`
	}

	// Check if either startTime or endTime is provided (but not both)
	if (startTimeStr != "" && endTimeStr == "") || (startTimeStr == "" && endTimeStr != "") {
		http.Error(w, "Both startTime and endTime must be provided together. Use RFC3339 format", http.StatusBadRequest)
		return
	}

	// If both are provided, parse them
	if startTimeStr != "" && endTimeStr != "" {
		startTime, err := time.Parse(time.RFC3339, startTimeStr)
		if err != nil {
			http.Error(w, "Invalid startTime format. Use RFC3339 format", http.StatusBadRequest)
			return
		}

		endTime, err := time.Parse(time.RFC3339, endTimeStr)
		if err != nil {
			http.Error(w, "Invalid endTime format. Use RFC3339 format", http.StatusBadRequest)
			return
		}

		// Validate that start time is before end time
		if !startTime.Before(endTime) {
			http.Error(w, "startTime must be before endTime", http.StatusBadRequest)
			return
		}

		timeRange = &struct {
			StartTime time.Time `json:"startTime"`
			EndTime   time.Time `json:"endTime"`
		}{
			StartTime: startTime,
			EndTime:   endTime,
		}
	}

	// Create request for NATS
	request := struct {
		Type      string      `json:"type"`
		TimeRange interface{} `json:"timeRange,omitempty"`
		Source    *string     `json:"source,omitempty"`
		UserID    *string     `json:"userId,omitempty"`
		Limit     int         `json:"limit"`
		Offset    int         `json:"offset"`
	}{
		Type:   "logs.search",
		Limit:  limit,
		Offset: offset,
	}

	if timeRange != nil {
		request.TimeRange = timeRange
	}

	if source != "" {
		request.Source = &source
	}

	if userID != "" {
		request.UserID = &userID
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		log.Printf("Failed to marshal search request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	reply, err := h.nc.Request("logs.search", jsonData, 10*time.Second)
	if err != nil {
		log.Printf("Failed to search logs: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	// Send response
	w.Write(reply.Data)
}
