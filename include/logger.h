// ============================================================
// logger.h
//
// Optional file-based packet logger.
// Output format is determined by the file extension:
//   .csv  → comma-separated values (easy to import into Excel/pandas)
//   .txt  → human-readable columnar text (mirrors terminal output)
// ============================================================
#pragma once

#include <string>
#include <fstream>
#include "packet_parser.h"

class Logger {
public:
    // filename: path to output file, or empty string to disable logging
    explicit Logger(const std::string& filename);
    ~Logger();

    // No copying — Logger owns a file handle
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    // Open the file for writing and emit the appropriate header row.
    // Returns false if the file cannot be opened.
    bool open();

    // Write one packet record to the file.
    // No-op if the logger is not open.
    void log(const ParsedPacket& pkt);

    // Close the file (also called automatically by the destructor)
    void close();

    bool isOpen() const { return file_.is_open(); }

private:
    enum class Format { CSV, TXT };

    void writeCsvHeader();
    void writeCsvRecord(const ParsedPacket& pkt);
    void writeTxtRecord(const ParsedPacket& pkt);

    std::string   filename_;
    std::ofstream file_;
    Format        format_ = Format::TXT;
};
