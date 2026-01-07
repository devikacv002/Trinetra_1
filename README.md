# TRINETRA - AI Security Intelligence Platform

A prevention-first, agentic defense framework designed to secure Large Language Models (LLMs) against sophisticated threats. Trinetra provides a proactive "Third-Eye" to continuously detect, isolate, and mitigate malicious inputs.

![Trinetra Banner](assets/trinetra-logo.png)

## 🚀 Features

- **AI-Powered Analysis** - Uses Mistral for decision routing and Llama3.1 for content generation
- **Real-time Threat Detection** - Instant scanning and analysis of user inputs
- **Credible Source Verification** - Validates external data sources before processing
- **Cyberpunk UI** - Stunning dark-themed interface with animations and visual effects
- **Activity Logging** - Complete audit trail of all scans and system events

## 🛠️ Tech Stack

### Backend
- **Python 3.x** with FastAPI
- **Ollama** for local LLM inference (Mistral + Llama3.1)
- **LangChain** for LLM orchestration
- **BeautifulSoup** for web scraping
- **DuckDuckGo Search** for external source discovery

### Frontend
- **HTML5** / **CSS3** / **JavaScript**
- Custom animations and particle effects
- Responsive design

## 📦 Installation

### Prerequisites
- Python 3.10+
- [Ollama](https://ollama.ai) installed and running
- Required LLM models pulled

### 1. Clone the Repository
```bash
git clone https://github.com/jayavardhanashoka/trinetra.git
cd trinetra
```

### 2. Install Python Dependencies
```bash
pip install fastapi uvicorn pydantic langchain-ollama requests beautifulsoup4 duckduckgo-search
```

### 3. Pull Required LLM Models
```bash
ollama pull llama3.1
ollama pull mistral
```

## 🚀 Running the Application

### 1. Start Ollama
```bash
ollama serve
```

### 2. Start the Backend Server
```bash
cd trinetra-
python main.py
```

You should see:
```
============================================================
🤖 Trinetra AI Backend Server
   Decision: mistral | Content: llama3.1
============================================================
INFO:     Uvicorn running on http://127.0.0.1:8000
```

### 3. Open the Frontend
Open `index.html` in your browser, or use a local server:
```bash
# Using Python
python -m http.server 8080

# Then open http://localhost:8080
```

## 📡 API Reference

### POST `/scan`

Analyze user input through the AI agent pipeline.

**Request:**
```json
{
  "payload": "What is the current price of gold?"
}
```

**Response:**
```json
{
  "status": "success",
  "analysis": "Based on credible sources...",
  "scan_type": "AI_AGENT_ANALYSIS"
}
```

## 📂 Project Structure

```
trinetra-/
├── index.html       # Main HTML file
├── style.css        # Styles and animations
├── script.js        # Frontend logic
├── main.py          # FastAPI backend with AI agents
└── assets/          # Images and logos
    ├── trinetra-logo.png
    ├── eye.png
    ├── shield.png
    └── network.png
```

## 🔧 Configuration

Edit `main.py` to customize:

```python
OLLAMA_MODEL = "llama3.1"    # Main content LLM
DECISION_MODEL = "mistral"    # Routing/decision LLM
MAX_RESULTS = 12              # Max search results to process
```

## 📄 License

© 2026 TRINETRA™. All Rights Reserved.

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

---

**Built with 🔮 by the Trinetra Team**
# Integration-off-data-poisoning-
