// source/services/ThreatAnalyzer/models.go
package main

import (
	"encoding/json"
	"time"
)

// Threat represents the threat alert structure
type Threat struct {
	ID            string    `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	UserID        string    `json:"user_id"`
	IPAddress     string    `json:"ip_address"`
	Action        string    `json:"action"`
	FileName      string    `json:"file_name,omitempty"`
	DatabaseQuery string    `json:"database_query,omitempty"`
	ThreatType    string    `json:"threat_type"`
	Severity      string    `json:"severity"`
}

// MarshalJSON customizes the JSON marshaling for Threat to format timestamp correctly
func (t Threat) MarshalJSON() ([]byte, error) {
	type ThreatAlias Threat // Create alias to avoid infinite recursion

	// Format timestamp as "2025-03-26 2:45:00" (space-separated, no timezone)
	timestampStr := t.Timestamp.Format("2006-01-02 15:04:05")

	// Create a temporary struct with string timestamp
	temp := struct {
		ID            string `json:"id"`
		Timestamp     string `json:"timestamp"`
		UserID        string `json:"user_id"`
		IPAddress     string `json:"ip_address"`
		Action        string `json:"action"`
		FileName      string `json:"file_name,omitempty"`
		DatabaseQuery string `json:"database_query,omitempty"`
		ThreatType    string `json:"threat_type"`
		Severity      string `json:"severity"`
	}{
		ID:            t.ID,
		Timestamp:     timestampStr,
		UserID:        t.UserID,
		IPAddress:     t.IPAddress,
		Action:        t.Action,
		FileName:      t.FileName,
		DatabaseQuery: t.DatabaseQuery,
		ThreatType:    t.ThreatType,
		Severity:      t.Severity,
	}

	return json.Marshal(temp)
}

// ThreatType constants
const (
	ThreatTypeCredentialStuffing  = "Credential Stuffing"
	ThreatTypePrivilegeEscalation = "Privilege Escalation"
	ThreatTypeAccountTakeover     = "Account Takeover"
	ThreatTypeDataExfiltration    = "Data Exfiltration"
	ThreatTypeInsiderThreat       = "Insider Threat"
)

// Severity constants
const (
	SeverityLow      = "Low"
	SeverityMedium   = "Medium"
	SeverityHigh     = "High"
	SeverityCritical = "Critical"
)

// Threat request models

// GetAllThreatsRequest represents the request for retrieving all threats
type GetAllThreatsRequest struct {
	Type   string `json:"type"`   // "threats.getAll"
	Limit  int    `json:"limit"`  // Number of records to return
	Offset int    `json:"offset"` // Number of records to skip
}

// GetThreatByIdRequest represents the request for retrieving a specific threat by ID
type GetThreatByIdRequest struct {
	Type     string `json:"type"`     // "threats.getById"
	ThreatID string `json:"threatId"` // The threat ID to retrieve
	Limit    int    `json:"limit"`    // Number of records to return
	Offset   int    `json:"offset"`   // Number of records to skip
}

// SearchThreatsRequest represents the request for searching threats with filters
type SearchThreatsRequest struct {
	Type       string     `json:"type"` // "threats.search"
	TimeRange  *TimeRange `json:"timeRange,omitempty"`
	UserID     *string    `json:"userId,omitempty"`
	ThreatType *string    `json:"threatType,omitempty"`
	Severity   *string    `json:"severity,omitempty"`
	Limit      int        `json:"limit"`
	Offset     int        `json:"offset"`
}

// TimeRange represents a time range for filtering
type TimeRange struct {
	StartTime time.Time `json:"startTime"`
	EndTime   time.Time `json:"endTime"`
}

// ThreatsResponse represents the response structure for threat retrieval
type ThreatsResponse struct {
	Status    string      `json:"status"`              // "success", "error", "accepted"
	Message   string      `json:"message"`             // Human readable message
	Data      interface{} `json:"data,omitempty"`      // The actual threat data
	Total     int         `json:"total,omitempty"`     // Total number of records
	Limit     int         `json:"limit"`               // Number of records per page
	Offset    int         `json:"offset"`              // Number of records skipped
	Timestamp time.Time   `json:"timestamp"`           // Response timestamp
	RequestID string      `json:"requestId,omitempty"` // Unique request identifier
}
