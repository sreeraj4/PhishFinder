#!/bin/bash

# Advanced Phishing URL Detection System - Launch Script

clear
echo "=========================================="
echo "  Advanced Phishing URL Detection System"
echo "=========================================="
echo ""

# Color codes for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}🔐 Checking Python installation...${NC}"

# Check if Python 3 is available
if command -v python3 &> /dev/null; then
    PYTHON_CMD="python3"
    echo -e "${GREEN}✅ Python 3 found!${NC}"
elif command -v python &> /dev/null; then
    # Check if python is actually Python 3
    PYTHON_VERSION=$(python -c 'import sys; print(sys.version_info.major)')
    if [ "$PYTHON_VERSION" -eq "3" ]; then
        PYTHON_CMD="python"
        echo -e "${GREEN}✅ Python 3 found!${NC}"
    else
        echo -e "${RED}❌ Python 3 not found! Please install Python 3.8 or higher.${NC}"
        echo -e "${YELLOW}📥 Download from: https://python.org/downloads/${NC}"
        read -p "Press Enter to exit..."
        exit 1
    fi
else
    echo -e "${RED}❌ Python not found! Please install Python 3.8 or higher.${NC}"
    echo -e "${YELLOW}📥 Download from: https://python.org/downloads/${NC}"
    read -p "Press Enter to exit..."
    exit 1
fi

echo ""
echo -e "${BLUE}🔧 Checking dependencies...${NC}"

# Check if pip is available
if ! command -v pip &> /dev/null && ! command -v pip3 &> /dev/null; then
    echo -e "${RED}❌ pip not found! Please install pip.${NC}"
    read -p "Press Enter to exit..."
    exit 1
fi

# Determine pip command
if command -v pip3 &> /dev/null; then
    PIP_CMD="pip3"
else
    PIP_CMD="pip"
fi

# Check if scikit-learn is installed (key dependency indicator)
$PYTHON_CMD -c "import sklearn" 2>/dev/null
if [ $? -ne 0 ]; then
    echo -e "${YELLOW}⚠️ Dependencies not installed. Installing now...${NC}"
    $PIP_CMD install -r requirements.txt
    if [ $? -ne 0 ]; then
        echo -e "${RED}❌ Failed to install dependencies!${NC}"
        echo -e "${YELLOW}Try running manually: $PIP_CMD install -r requirements.txt${NC}"
        read -p "Press Enter to exit..."
        exit 1
    fi
else
    echo -e "${GREEN}✅ Dependencies OK!${NC}"
fi

echo ""
echo -e "${BLUE}🚀 Starting phishing detection application...${NC}"
echo ""

# Make sure we're in the right directory
cd "$(dirname "$0")"

# Run the application
$PYTHON_CMD phishing_detector.py

echo ""
echo -e "${BLUE}🔒 Application closed.${NC}"
read -p "Press Enter to exit..."
