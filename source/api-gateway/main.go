package main

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/gorilla/mux"
)

func main() {
	// Initialize handlers
	logHandler := NewLogHandler()
	threatHandler := NewThreatHandler()

	// Set up router
	router := mux.NewRouter()

	// Register log routes
	router.HandleFunc("/api/logs", logHandler.CreateLog).Methods("POST")
	router.HandleFunc("/api/logs", logHandler.GetAllLogs).Methods("GET")
	router.HandleFunc("/api/logs/search", logHandler.SearchLogs).Methods("GET")
	router.HandleFunc("/api/logs/{logId}", logHandler.GetLogById).Methods("GET")

	// Register threat routes
	router.HandleFunc("/api/threats", threatHandler.GetAllThreats).Methods("GET")
	router.HandleFunc("/api/threats/search", threatHandler.SearchThreats).Methods("GET")
	router.HandleFunc("/api/threats/{threatId}", threatHandler.GetThreatById).Methods("GET")
	router.HandleFunc("/api/threats/analyze", threatHandler.AnalyzeThreats).Methods("POST")

	// Health check endpoint
	router.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
	}).Methods("GET")

	log.Println("API Gateway started successfully on :8080")

	// Start HTTP server
	log.Fatal(http.ListenAndServe(":8080", router))
}
