#include <iostream>
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <vector>
#include <string>
#include <map>
#include <thread>
#include <chrono>
#include <fstream>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

class XillenRATScanner {
private:
    std::vector<int> suspicious_ports;
    std::vector<std::string> suspicious_processes;
    std::vector<std::string> suspicious_ips;
    std::map<std::string, std::vector<std::string>> detected_connections;
    bool scanning_active;
    
public:
    XillenRATScanner() : scanning_active(false) {
        initialize_suspicious_patterns();
        initialize_winsock();
    }
    
    ~XillenRATScanner() {
        WSACleanup();
    }
    
    void initialize_suspicious_patterns() {
        suspicious_ports = {
            4444, 8080, 1337, 6667, 6668, 6669, 7000, 7001, 7002,
            8000, 8001, 8002, 9000, 9001, 9002, 12345, 12346, 12347,
            54321, 54322, 54323, 65535, 31337, 31338, 31339
        };
        
        suspicious_processes = {
            "rat.exe", "backdoor.exe", "trojan.exe", "malware.exe",
            "spy.exe", "keylogger.exe", "stealer.exe", "bot.exe",
            "client.exe", "agent.exe", "daemon.exe", "service.exe"
        };
        
        suspicious_ips = {
            "192.168.1.100", "10.0.0.1", "172.16.0.1",
            "127.0.0.1", "0.0.0.0", "255.255.255.255"
        };
    }
    
    void initialize_winsock() {
        WSADATA wsa_data;
        if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
            std::cerr << "[-] Failed to initialize Winsock" << std::endl;
        }
    }
    
    std::vector<std::string> get_running_processes() {
        std::vector<std::string> processes;
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        
        if (snapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe32;
            pe32.dwSize = sizeof(PROCESSENTRY32);
            
            if (Process32First(snapshot, &pe32)) {
                do {
                    processes.push_back(std::string(pe32.szExeFile));
                } while (Process32Next(snapshot, &pe32));
            }
            CloseHandle(snapshot);
        }
        
        return processes;
    }
    
    bool is_process_suspicious(const std::string& process_name) {
        std::string lower_name = process_name;
        std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(), ::tolower);
        
        for (const auto& suspicious : suspicious_processes) {
            if (lower_name.find(suspicious) != std::string::npos) {
                return true;
            }
        }
        return false;
    }
    
    std::vector<std::pair<std::string, int>> get_tcp_connections() {
        std::vector<std::pair<std::string, int>> connections;
        
        MIB_TCPTABLE_OWNER_PID* tcp_table;
        DWORD table_size = 0;
        
        if (GetExtendedTcpTable(NULL, &table_size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER) {
            tcp_table = (MIB_TCPTABLE_OWNER_PID*)malloc(table_size);
            
            if (GetExtendedTcpTable(tcp_table, &table_size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                for (DWORD i = 0; i < tcp_table->dwNumEntries; i++) {
                    MIB_TCPROW_OWNER_PID row = tcp_table->table[i];
                    
                    if (row.dwState == MIB_TCP_STATE_LISTEN || row.dwState == MIB_TCP_STATE_ESTABLISHED) {
                        char ip_str[INET_ADDRSTRLEN];
                        inet_ntop(AF_INET, &row.dwLocalAddr, ip_str, INET_ADDRSTRLEN);
                        
                        int port = ntohs(row.dwLocalPort);
                        connections.push_back({std::string(ip_str), port});
                    }
                }
            }
            free(tcp_table);
        }
        
        return connections;
    }
    
    std::vector<std::pair<std::string, int>> get_udp_connections() {
        std::vector<std::pair<std::string, int>> connections;
        
        MIB_UDPTABLE_OWNER_PID* udp_table;
        DWORD table_size = 0;
        
        if (GetExtendedUdpTable(NULL, &table_size, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER) {
            udp_table = (MIB_UDPTABLE_OWNER_PID*)malloc(table_size);
            
            if (GetExtendedUdpTable(udp_table, &table_size, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                for (DWORD i = 0; i < udp_table->dwNumEntries; i++) {
                    MIB_UDPROW_OWNER_PID row = udp_table->table[i];
                    
                    char ip_str[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &row.dwLocalAddr, ip_str, INET_ADDRSTRLEN);
                    
                    int port = ntohs(row.dwLocalPort);
                    connections.push_back({std::string(ip_str), port});
                }
            }
            free(udp_table);
        }
        
        return connections;
    }
    
    bool is_port_suspicious(int port) {
        return std::find(suspicious_ports.begin(), suspicious_ports.end(), port) != suspicious_ports.end();
    }
    
    bool is_ip_suspicious(const std::string& ip) {
        return std::find(suspicious_ips.begin(), suspicious_ips.end(), ip) != suspicious_ips.end();
    }
    
    std::string get_process_name_by_pid(DWORD pid) {
        HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (process == NULL) {
            return "Unknown";
        }
        
        char process_name[MAX_PATH];
        if (GetModuleBaseNameA(process, NULL, process_name, MAX_PATH) == 0) {
            CloseHandle(process);
            return "Unknown";
        }
        
        CloseHandle(process);
        return std::string(process_name);
    }
    
    void scan_network_connections() {
        std::cout << "[+] Scanning network connections..." << std::endl;
        
        auto tcp_connections = get_tcp_connections();
        auto udp_connections = get_udp_connections();
        
        std::cout << "    TCP connections: " << tcp_connections.size() << std::endl;
        std::cout << "    UDP connections: " << udp_connections.size() << std::endl;
        
        bool suspicious_found = false;
        
        for (const auto& conn : tcp_connections) {
            if (is_port_suspicious(conn.second) || is_ip_suspicious(conn.first)) {
                std::cout << "[-] Suspicious TCP connection: " << conn.first << ":" << conn.second << std::endl;
                detected_connections["TCP"].push_back(conn.first + ":" + std::to_string(conn.second));
                suspicious_found = true;
            }
        }
        
        for (const auto& conn : udp_connections) {
            if (is_port_suspicious(conn.second) || is_ip_suspicious(conn.first)) {
                std::cout << "[-] Suspicious UDP connection: " << conn.first << ":" << conn.second << std::endl;
                detected_connections["UDP"].push_back(conn.first + ":" + std::to_string(conn.second));
                suspicious_found = true;
            }
        }
        
        if (!suspicious_found) {
            std::cout << "    [+] No suspicious network connections found" << std::endl;
        }
    }
    
    void scan_listening_ports() {
        std::cout << "[+] Scanning listening ports..." << std::endl;
        
        auto tcp_connections = get_tcp_connections();
        bool suspicious_found = false;
        
        for (const auto& conn : tcp_connections) {
            if (is_port_suspicious(conn.second)) {
                std::cout << "[-] Suspicious listening port: " << conn.first << ":" << conn.second << std::endl;
                suspicious_found = true;
            }
        }
        
        if (!suspicious_found) {
            std::cout << "    [+] No suspicious listening ports found" << std::endl;
        }
    }
    
    void scan_processes() {
        std::cout << "[+] Scanning running processes..." << std::endl;
        
        auto processes = get_running_processes();
        bool suspicious_found = false;
        
        for (const auto& process : processes) {
            if (is_process_suspicious(process)) {
                std::cout << "[-] Suspicious process detected: " << process << std::endl;
                detected_connections["Process"].push_back(process);
                suspicious_found = true;
            }
        }
        
        if (!suspicious_found) {
            std::cout << "    [+] No suspicious processes found" << std::endl;
        }
    }
    
    void scan_registry_persistence() {
        std::cout << "[+] Scanning registry persistence..." << std::endl;
        
        HKEY hkey;
        bool suspicious_found = false;
        
        std::vector<std::string> registry_keys = {
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"
        };
        
        for (const auto& key_path : registry_keys) {
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key_path.c_str(), 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
                char value_name[256];
                DWORD value_name_size = sizeof(value_name);
                DWORD index = 0;
                
                while (RegEnumValueA(hkey, index, value_name, &value_name_size, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
                    std::string value = value_name;
                    std::transform(value.begin(), value.end(), value.begin(), ::tolower);
                    
                    if (value.find("rat") != std::string::npos || 
                        value.find("backdoor") != std::string::npos ||
                        value.find("trojan") != std::string::npos) {
                        
                        std::cout << "[-] Suspicious registry value: " << value_name << std::endl;
                        detected_connections["Registry"].push_back(std::string(value_name));
                        suspicious_found = true;
                    }
                    
                    value_name_size = sizeof(value_name);
                    index++;
                }
                RegCloseKey(hkey);
            }
        }
        
        if (!suspicious_found) {
            std::cout << "    [+] No suspicious registry entries found" << std::endl;
        }
    }
    
    void scan_file_system() {
        std::cout << "[+] Scanning file system..." << std::endl;
        
        std::vector<std::string> suspicious_paths = {
            "C:\\temp\\", "C:\\temp2\\", "C:\\users\\public\\",
            "C:\\programdata\\", "C:\\windows\\temp\\"
        };
        
        bool suspicious_found = false;
        
        for (const auto& path : suspicious_paths) {
            WIN32_FIND_DATAA find_data;
            HANDLE find_handle = FindFirstFileA((path + "*").c_str(), &find_data);
            
            if (find_handle != INVALID_HANDLE_VALUE) {
                do {
                    std::string filename = find_data.cFileName;
                    std::transform(filename.begin(), filename.end(), filename.begin(), ::tolower);
                    
                    if (filename.find("rat") != std::string::npos ||
                        filename.find("backdoor") != std::string::npos ||
                        filename.find("trojan") != std::string::npos ||
                        filename.find("malware") != std::string::npos) {
                        
                        std::cout << "[-] Suspicious file: " << path << find_data.cFileName << std::endl;
                        detected_connections["FileSystem"].push_back(path + find_data.cFileName);
                        suspicious_found = true;
                    }
                } while (FindNextFileA(find_handle, &find_data));
                FindClose(find_handle);
            }
        }
        
        if (!suspicious_found) {
            std::cout << "    [+] No suspicious files found" << std::endl;
        }
    }
    
    void perform_full_scan() {
        std::cout << "[+] Starting XILLEN RAT Scanner full scan..." << std::endl;
        std::cout << "===============================================" << std::endl;
        
        scan_processes();
        std::cout << std::endl;
        
        scan_network_connections();
        std::cout << std::endl;
        
        scan_listening_ports();
        std::cout << std::endl;
        
        scan_registry_persistence();
        std::cout << std::endl;
        
        scan_file_system();
        std::cout << std::endl;
        
        print_scan_summary();
    }
    
    void print_scan_summary() {
        std::cout << "=== SCAN SUMMARY ===" << std::endl;
        
        int total_threats = 0;
        for (const auto& category : detected_connections) {
            total_threats += category.second.size();
        }
        
        if (total_threats == 0) {
            std::cout << "[+] No RAT indicators detected. System appears clean." << std::endl;
        } else {
            std::cout << "[!] RAT indicators detected: " << total_threats << std::endl;
            std::cout << std::endl;
            
            for (const auto& category : detected_connections) {
                if (!category.second.empty()) {
                    std::cout << category.first << " threats:" << std::endl;
                    for (const auto& threat : category.second) {
                        std::cout << "  - " << threat << std::endl;
                    }
                    std::cout << std::endl;
                }
            }
        }
    }
    
    void start_continuous_scanning() {
        if (scanning_active) {
            std::cout << "[-] Continuous scanning already active" << std::endl;
            return;
        }
        
        scanning_active = true;
        std::cout << "[+] Starting continuous RAT scanning..." << std::endl;
        
        std::thread scan_thread([this]() {
            while (scanning_active) {
                std::this_thread::sleep_for(std::chrono::minutes(5));
                
                std::cout << "\n[+] Performing periodic RAT scan..." << std::endl;
                auto tcp_connections = get_tcp_connections();
                
                for (const auto& conn : tcp_connections) {
                    if (is_port_suspicious(conn.second)) {
                        std::cout << "[!] NEW RAT INDICATOR: " << conn.first << ":" << conn.second << std::endl;
                    }
                }
            }
        });
        
        scan_thread.detach();
    }
    
    void stop_continuous_scanning() {
        scanning_active = false;
        std::cout << "[+] Continuous scanning stopped" << std::endl;
    }
    
    void save_report(const std::string& filename) {
        std::ofstream file(filename);
        if (file.is_open()) {
            file << "XILLEN RAT Scanner Report" << std::endl;
            file << "==========================" << std::endl;
            file << "Scan completed at: " << std::chrono::system_clock::now().time_since_epoch().count() << std::endl;
            file << std::endl;
            
            if (detected_connections.empty()) {
                file << "No RAT indicators detected." << std::endl;
            } else {
                file << "Detected RAT indicators:" << std::endl;
                for (const auto& category : detected_connections) {
                    if (!category.second.empty()) {
                        file << category.first << ":" << std::endl;
                        for (const auto& threat : category.second) {
                            file << "  - " << threat << std::endl;
                        }
                        file << std::endl;
                    }
                }
            }
            
            file.close();
            std::cout << "[+] Report saved to: " << filename << std::endl;
        } else {
            std::cout << "[-] Failed to save report" << std::endl;
        }
    }
};

int main() {
    SetConsoleOutputCP(CP_UTF8);
    
    std::cout << "=========================================" << std::endl;
    std::cout << "    XILLEN RAT Scanner v1.0" << std::endl;
    std::cout << "=========================================" << std::endl;
    std::cout << std::endl;
    
    XillenRATScanner scanner;
    
    char choice;
    do {
        std::cout << "Select option:" << std::endl;
        std::cout << "1. Full system scan" << std::endl;
        std::cout << "2. Start continuous scanning" << std::endl;
        std::cout << "3. Stop continuous scanning" << std::endl;
        std::cout << "4. Save report" << std::endl;
        std::cout << "5. Exit" << std::endl;
        std::cout << "Choice: ";
        std::cin >> choice;
        
        switch (choice) {
            case '1':
                scanner.perform_full_scan();
                break;
            case '2':
                scanner.start_continuous_scanning();
                break;
            case '3':
                scanner.stop_continuous_scanning();
                break;
            case '4':
                scanner.save_report("rat_scanner_report.txt");
                break;
            case '5':
                std::cout << "[+] Exiting..." << std::endl;
                break;
            default:
                std::cout << "[-] Invalid choice" << std::endl;
        }
        
        std::cout << std::endl;
    } while (choice != '5');
    
    return 0;
}
