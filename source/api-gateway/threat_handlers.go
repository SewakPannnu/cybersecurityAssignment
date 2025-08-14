package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/nats-io/nats.go"
)

type ThreatHandler struct {
	nc *nats.Conn
}

// NewThreatHandler creates a new threat handler instance
func NewThreatHandler() *ThreatHandler {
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

	return &ThreatHandler{
		nc: nc,
	}
}

// GetAllThreats handles GET /api/threats request
func (h *ThreatHandler) GetAllThreats(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	limit, offset := addPagination(10, 0, r)

	// Create request for NATS
	request := struct {
		Type   string `json:"type"`
		Limit  int    `json:"limit"`
		Offset int    `json:"offset"`
	}{
		Type:   "threats.getAll",
		Limit:  limit,
		Offset: offset,
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		log.Printf("Failed to marshal getAll threats request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	reply, err := h.nc.Request("threats.getAll", jsonData, 4*time.Second)
	if err != nil {
		log.Printf("Failed to get threats: %v", err)
		http.Error(w, "Internal server error", http.StatusServiceUnavailable)
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	w.Write(reply.Data)
}

// GetThreatById handles GET /api/threats/{threatId} request
func (h *ThreatHandler) GetThreatById(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	threatID := vars["threatId"]

	if threatID == "" {
		http.Error(w, "Threat ID is required", http.StatusBadRequest)
		return
	}

	limit, offset := addPagination(1, 0, r)

	// Create request for NATS
	request := struct {
		Type     string `json:"type"`
		ThreatID string `json:"threatId"`
		Limit    int    `json:"limit"`
		Offset   int    `json:"offset"`
	}{
		Type:     "threats.getById",
		ThreatID: threatID,
		Limit:    limit,
		Offset:   offset,
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		log.Printf("Failed to marshal getThreatById request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	reply, err := h.nc.Request("threats.getById", jsonData, 10*time.Second)
	if err != nil {
		log.Printf("Failed to get threat by ID: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	w.Write(reply.Data)
}

// SearchThreats handles GET /api/threats/search request
func (h *ThreatHandler) SearchThreats(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	userID := r.URL.Query().Get("userId")
	threatType := r.URL.Query().Get("threatType")
	severity := r.URL.Query().Get("severity")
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
		Type       string      `json:"type"`
		TimeRange  interface{} `json:"timeRange,omitempty"`
		UserID     *string     `json:"userId,omitempty"`
		ThreatType *string     `json:"threatType,omitempty"`
		Severity   *string     `json:"severity,omitempty"`
		Limit      int         `json:"limit"`
		Offset     int         `json:"offset"`
	}{
		Type:   "threats.search",
		Limit:  limit,
		Offset: offset,
	}

	if timeRange != nil {
		request.TimeRange = timeRange
	}

	if userID != "" {
		request.UserID = &userID
	}

	if threatType != "" {
		request.ThreatType = &threatType
	}

	if severity != "" {
		request.Severity = &severity
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		log.Printf("Failed to marshal search threats request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	reply, err := h.nc.Request("threats.search", jsonData, 10*time.Second)
	if err != nil {
		log.Printf("Failed to search threats: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	// Send response
	w.Write(reply.Data)
}

// AnalyzeThreats handles POST /api/threats/analyze request
// This endpoint delegates all threat analysis logic to the ThreatAnalyzer service
func (h *ThreatHandler) AnalyzeThreats(w http.ResponseWriter, r *http.Request) {
	log.Printf("Starting threat analysis for all logs...")

	// Create simple request to ThreatAnalyzer service
	request := struct {
		Type string `json:"type"`
	}{
		Type: "new.analyze",
	}

	requestData, err := json.Marshal(request)
	if err != nil {
		log.Printf("Failed to marshal analyze request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Send to ThreatAnalyzer service with longer timeout for bulk analysis
	reply, err := h.nc.Request("new.analyze", requestData, 90*time.Second)
	if err != nil {
		log.Printf("Failed to send threat analysis request: %v", err)
		http.Error(w, "Internal server error", http.StatusServiceUnavailable)
		return
	}

	// Set response headers
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	// Forward the response from ThreatAnalyzer service
	w.Write(reply.Data)
	log.Printf("Threat analysis request sent to ThreatAnalyzer service")
}
