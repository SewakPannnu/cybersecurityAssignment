package models

import "time"

type UserLog struct {
	Timestamp     time.Time `json:"timestamp" validate:"required"`    // RFC3339 format
	UserID        string    `json:"userId" validate:"required"`       // user123
	IPAddress     string    `json:"ipAddress" validate:"required,ip"` // IPv4/IPv6
	Action        string    `json:"action" validate:"required"`       // e.g. fileAccess, loginFailed
	FileName      *string   `json:"fileName,omitempty"`               // nullable
	DatabaseQuery *string   `json:"databaseQuery,omitempty"`          // nullable
}

// GetLogsRequest represents the request structure for retrieving logs/threats
type GetLogsRequest struct {
	Type      string     `json:"type"`   // "logs.get"
	Action    string     `json:"action"` // "logid" - the action type
	TimeRange *TimeRange `json:"timeRange,omitempty"`
	Source    *string    `json:"source,omitempty"`
	UserID    *string    `json:"userId,omitempty"`
	Limit     int        `json:"limit"`
	Offset    int        `json:"offset"`
}

// GetAllLogsRequest represents the request for retrieving all logs
type GetAllLogsRequest struct {
	Type   string `json:"type"`   // "logs.getAll"
	Limit  int    `json:"limit"`  // Number of records to return
	Offset int    `json:"offset"` // Number of records to skip
}

// GetLogByIdRequest represents the request for retrieving a specific log by ID
type GetLogByIdRequest struct {
	Type   string `json:"type"`   // "logs.getById"
	LogID  string `json:"logId"`  // The log ID to retrieve
	Limit  int    `json:"limit"`  // Number of records to return
	Offset int    `json:"offset"` // Number of records to skip
}

// SearchLogsRequest represents the request for searching logs with filters
type SearchLogsRequest struct {
	Type      string     `json:"type"` // "logs.search"
	TimeRange *TimeRange `json:"timeRange,omitempty"`
	Source    *string    `json:"source,omitempty"`
	UserID    *string    `json:"userId,omitempty"`
	Limit     int        `json:"limit"`
	Offset    int        `json:"offset"`
}

// TimeRange represents a time range for filtering
type TimeRange struct {
	StartTime time.Time `json:"startTime"`
	EndTime   time.Time `json:"endTime"`
}

// GetLogsResponse represents the response structure for log retrieval
type GetLogsResponse struct {
	Status    string      `json:"status"`              // "success", "error", "accepted"
	Message   string      `json:"message"`             // Human readable message
	Data      interface{} `json:"data,omitempty"`      // The actual log data
	Total     int         `json:"total,omitempty"`     // Total number of records
	Limit     int         `json:"limit"`               // Number of records per page
	Offset    int         `json:"offset"`              // Number of records skipped
	Timestamp time.Time   `json:"timestamp"`           // Response timestamp
	RequestID string      `json:"requestId,omitempty"` // Unique request identifier
}

// LogEntry represents a single log entry in the response
type LogEntry struct {
	ID            string    `json:"id"`                      // Elasticsearch document ID
	Timestamp     time.Time `json:"timestamp"`               // Log timestamp
	UserID        string    `json:"userId"`                  // User identifier
	IPAddress     string    `json:"ipAddress"`               // IP address
	Action        string    `json:"action"`                  // Action performed
	FileName      *string   `json:"fileName,omitempty"`      // File name (if applicable)
	DatabaseQuery *string   `json:"databaseQuery,omitempty"` // Database query (if applicable)
	ThreatLevel   string    `json:"threatLevel,omitempty"`   // "low", "medium", "high", "critical"
	ThreatType    string    `json:"threatType,omitempty"`    // "suspicious_login", "file_access", "db_query", etc.
	Source        string    `json:"source,omitempty"`        // Source system/application
	CreatedAt     time.Time `json:"createdAt"`               // When this log was created
	UpdatedAt     time.Time `json:"updatedAt"`               // When this log was last updated
}

// ErrorResponse represents an error response
type ErrorResponse struct {
	Status    string    `json:"status"`              // Always "error"
	Message   string    `json:"message"`             // Error description
	Code      string    `json:"code,omitempty"`      // Error code
	Timestamp time.Time `json:"timestamp"`           // Error timestamp
	RequestID string    `json:"requestId,omitempty"` // Request identifier
	Details   string    `json:"details,omitempty"`   // Additional error details
}

// LogWrapper represents a single log entry from Elasticsearch with id
type LogWrapper struct {
	LogID string `json:"logId"`
	UserLog
}

type LogsResponse struct {
	Status    string       `json:"status"`
	Message   string       `json:"message"`
	Data      []LogWrapper `json:"data"`
	Total     int          `json:"total"`
	Limit     int          `json:"limit"`
	Offset    int          `json:"offset"`
	Timestamp time.Time    `json:"timestamp"`
	RequestID string       `json:"requestId,omitempty"`
}
