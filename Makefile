CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
LDFLAGS = -lws2_32 -liphlpapi -lpsapi
TARGET = xillen_rat_scanner.exe
SOURCE = rat_scanner.cpp

$(TARGET): $(SOURCE)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SOURCE) $(LDFLAGS)

clean:
	del $(TARGET)

.PHONY: clean
