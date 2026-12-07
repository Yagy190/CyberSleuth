# 🛡️ CyberSleuth AI — Autonomous Cybersecurity Investigation Platform

\<p align="center">
&#x20; \<b>Detect. Investigate. Understand. Defend.\</b>
\</p>

\<p align="center">   An AI-powered cybersecurity investigation platform that combines machine learning, Retrieval-Augmented Generation (RAG), multi-agent workflows, and security analytics to identify suspicious activities and simplify incident investigation. \</p>

\<p align="center">   \<img src="[https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge\&logo=fastapi\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB](https://img.shields.io/badge/React-20232A?style=for-the-badge\&logo=react\&logoColor=61DAFB)" />   \<img src="[https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge\&logo=typescript\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Machine%20Learning-FF6F00?style=for-the-badge&logo=scikitlearn&logoColor=white](https://img.shields.io/badge/Machine%20Learning-FF6F00?style=for-the-badge\&logo=scikitlearn\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge\&logo=docker\&logoColor=white)" /> \</p>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [Problem Statement](#-problem-statement)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [AI and Machine Learning](#-ai-and-machine-learning)
- [RAG Implementation](#-rag-implementation)
- [Multi-Agent Investigation Workflow](#-multi-agent-investigation-workflow)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [Environment Configuration](#-environment-configuration)
- [Running with Docker](#-running-with-docker)
- [API Documentation](#-api-documentation)
- [Synthetic Security Dataset](#-synthetic-security-dataset)
- [Deployment](#-deployment)
- [Security Considerations](#-security-considerations)
- [Future Improvements](#-future-improvements)
- [Contributing](#-contributing)
- [License](#-license)
- [Author](#-author)

---

## 🚀 Overview

**CyberSleuth AI** is an intelligent cybersecurity investigation platform designed to assist security analysts in identifying suspicious activities, detecting potential threats, and investigating security incidents.

Traditional security monitoring systems often generate large volumes of logs and alerts. Manually examining these events can be time-consuming and makes it difficult to understand relationships between different suspicious activities.

CyberSleuth addresses this challenge by integrating:

- Machine Learning-based anomaly detection.
- Rule-based threat detection.
- Retrieval-Augmented Generation (RAG).
- Multi-agent AI investigation workflows.
- MITRE ATT&CK knowledge integration.
- Interactive security dashboards.
- Automated incident reporting.

The platform processes security events, identifies potentially suspicious behavior, generates alerts, and enables AI-assisted investigations with supporting evidence and recommendations.

The objective is to make security investigation more structured, explainable, and efficient.

## 🎯 Problem Statement

Modern cybersecurity environments generate enormous amounts of security-related data, including:

- Authentication logs.
- Failed login attempts.
- Network activity.
- Privilege escalation events.
- Suspicious access patterns.
- System and application events.

Identifying meaningful threats from this information presents several challenges:

1. **Alert Overload:** Security analysts must process numerous alerts, many of which may not represent genuine threats.
2. **Manual Investigation:** Correlating events across different sources requires significant time and expertise.
3. **Lack of Context:** Traditional detection systems may identify suspicious behavior without explaining the associated attack techniques.
4. **Limited Explainability:** Security teams need evidence-backed findings rather than unexplained threat scores.
5. **Investigation Complexity:** Understanding the chronological sequence and relationships between events can be difficult.

CyberSleuth aims to address these challenges through an integrated AI-assisted security investigation workflow.

## ✨ Key Features

### 1. 🔍 Intelligent Threat Detection

Identifies potentially suspicious security events using deterministic detection rules and anomaly detection techniques.

Detection capabilities include:

- Brute-force activity identification.
- Suspicious authentication patterns.
- Privilege escalation indicators.
- Unusual security event patterns.
- Anomaly scoring.

### 2. 🤖 AI-Powered Security Investigation

Uses a multi-agent investigation workflow to analyze alerts and organize investigation findings.

The workflow includes:

- Alert triage.
- Event investigation.
- Threat intelligence retrieval.
- Timeline generation.
- Evidence verification.
- Incident report generation.

### 3. 🧠 Retrieval-Augmented Generation (RAG)

Integrates a cybersecurity knowledge base based on MITRE ATT&CK techniques.

The retrieval system combines:

- TF-IDF keyword similarity.
- Sentence Transformer embeddings.
- Cosine similarity.
- Hybrid relevance scoring.

This provides contextual security knowledge to support AI-assisted investigations.

### 4. 📊 Interactive Security Dashboard

Provides a centralized interface for monitoring and investigating security events.

The frontend includes:

- Security dashboard.
- Alert management.
- Incident management.
- Incident detail views.
- Investigation reports.
- Authentication interface.

### 5. 🕸️ Incident Relationship Visualization

Uses React Flow to visualize relationships between investigation entities and events through graph-based representations.

### 6. 📄 Automated Incident Reports

Generates structured investigation reports containing:

- Incident summary.
- Security findings.
- Investigation timeline.
- MITRE ATT&CK technique references.
- Confidence information.
- Recommended defensive actions.

### 7. 🧪 Synthetic Security Dataset

Includes synthetic security events for testing detection and investigation workflows.

The dataset contains benign events, suspicious scenarios, malformed records, and adversarial instruction-like log content.

### 8. 🔐 Authentication and Access Control

Implements JWT-based authentication for protected backend endpoints.

---

## 🏗️ System Architecture

CyberSleuth follows a modular architecture consisting of a frontend, backend, AI investigation layer, machine learning components, and database.

### High-Level Architecture

```mermaid
flowchart TD
    A["Security Event Data"] --> B["FastAPI Backend"]
    B --> C["Event Processing"]
    C --> D["Rule-Based Detection"]
    C --> E["ML Anomaly Detection"]
    D --> F["Alert Generation"]
    E --> F
    F --> G["AI Investigation Workflow"]
    G --> H["RAG Knowledge Retrieval"]
    H --> I["MITRE ATT&CK Knowledge Base"]
    G --> J["Investigation Findings"]
    J --> K["Timeline and Evidence Verification"]
    K --> L["Incident Report"]
    L --> M["React Dashboard"]
    B <--> N["Database"]
```

### Architecture Components

| Component         | Responsibility                       |
| ----------------- | ------------------------------------ |
| React Frontend    | User interface and visualization     |
| FastAPI Backend   | API services and business logic      |
| Detection Engine  | Rule-based threat detection          |
| ML Engine         | Anomaly scoring and classification   |
| RAG Engine        | Cybersecurity knowledge retrieval    |
| AI Agent Workflow | Multi-stage investigation            |
| Database          | Events, alerts, incidents, and users |
| Docker            | Containerized deployment             |

---

## 🧠 AI and Machine Learning

CyberSleuth combines traditional machine learning with AI-assisted investigation.

### Anomaly Detection

The repository includes an Isolation Forest-based anomaly detection component.

Isolation Forest is an unsupervised machine learning algorithm that identifies observations that differ significantly from normal patterns.

The system extracts features from security events and calculates anomaly scores.

Conceptually:

```text
Security Events
      |
      v
Feature Extraction
      |
      v
Isolation Forest
      |
      v
Anomaly Scoring
      |
      v
Potentially Suspicious Events
```

### Supervised Classification

The repository also contains a Gradient Boosting classification pipeline.

The training pipeline:

1. Loads security event data from CSV.
2. Parses structured JSON event details.
3. Creates binary labels for benign and suspicious events.
4. Separates categorical and numerical features.
5. Applies One-Hot Encoding to categorical features.
6. Trains a Gradient Boosting Classifier.
7. Evaluates predictions using a classification report.
8. Saves the trained pipeline using Joblib.

The prediction pipeline loads the trained model and generates benign or suspicious classifications for new input records.

**Important:** The training script currently reports metrics on its training data. Independent test-set evaluation is needed before treating those metrics as evidence of generalization performance.

---

## 📚 RAG Implementation

CyberSleuth incorporates Retrieval-Augmented Generation to provide contextual cybersecurity knowledge during investigations.

The RAG implementation uses a knowledge base containing MITRE ATT&CK-mapped security information.

### RAG Architecture

```mermaid
flowchart TD
    A["Investigation Query"] --> B["Text Processing"]
    B --> C["TF-IDF Retrieval"]
    B --> D["Sentence Transformer Embeddings"]
    D --> E["Cosine Similarity"]
    C --> F["Hybrid Scoring"]
    E --> F
    F --> G["Top-K Relevant Knowledge"]
    G --> H["AI Investigation Agent"]
    H --> I["Contextual Findings"]
```

### Retrieval Process

**Step 1 — Knowledge Base Creation**

Cybersecurity knowledge is organized into searchable chunks containing:

- Technique IDs.
- Technique names.
- Descriptions.
- MITRE ATT&CK tactics.
- Detection guidance.
- Mitigation recommendations.

**Step 2 — TF-IDF Retrieval**

TF-IDF identifies relevant knowledge chunks based on keyword similarity.

**Step 3 — Semantic Retrieval**

Sentence Transformer embeddings represent text as numerical vectors.

Cosine similarity measures the semantic relationship between the investigation query and indexed knowledge.

**Step 4 — Hybrid Scoring**

The retriever combines keyword and semantic similarity scores.

The implemented default scoring weights are:

- TF-IDF similarity: 30%.
- Embedding similarity: 70%.

**Step 5 — Contextual Investigation**

The most relevant knowledge chunks are passed into the investigation workflow to support contextual analysis.

### Supported Knowledge Examples

The built-in knowledge base includes MITRE ATT&CK techniques such as:

- T1110 — Brute Force.
- T1078 — Valid Accounts.
- T1548 — Abuse Elevation Control Mechanism.
- T1021 — Remote Services.
- T1071 — Application Layer Protocol.

---

## 🤖 Multi-Agent Investigation Workflow

One of the core components of CyberSleuth is its LangGraph-inspired multi-agent investigation architecture.

Instead of relying on a single analysis step, the system separates investigation into specialized stages.

### Investigation Pipeline

```mermaid
flowchart TD
    A["Security Alerts"] --> B["Triage Agent"]
    B --> C["Investigation Agent"]
    C --> D["Threat Intelligence Agent"]
    D --> E["Timeline Agent"]
    E --> F["Verification Agent"]
    F --> G["Report Generation Agent"]
    G --> H["Final Incident Report"]
```

### Agent Responsibilities

| Agent               | Responsibility                                      |
| ------------------- | --------------------------------------------------- |
| Triage              | Evaluates alert severity and investigation priority |
| Investigation       | Examines related security events                    |
| Threat Intelligence | Retrieves relevant MITRE ATT&CK knowledge           |
| Timeline            | Organizes events chronologically                    |
| Verification        | Checks findings against available evidence          |
| Report Generation   | Produces structured incident reports                |

### Evidence-Oriented Investigation

The workflow maintains investigation state containing:

- Related alerts.
- Security events.
- Retrieved MITRE knowledge.
- Timeline information.
- Investigation findings.
- Verified findings.
- Unsupported claims.
- Confidence information.
- Recommendations.
- Relationship graph data.

This approach helps separate evidence-supported findings from unsupported hypotheses.

### Mock and Real LLM Modes

CyberSleuth supports a deterministic mock LLM mode.

When `MOCK_LLM=true`, the application uses predefined template-based responses rather than making real Gemini API calls.

When configured with a Gemini API key and the required optional dependencies, the application can use Gemini 2.0 Flash for LLM-based investigation.

---

## 🛠️ Technology Stack

### Frontend

| Technology     | Purpose                       |
| -------------- | ----------------------------- |
| React 18       | Component-based UI            |
| TypeScript     | Type safety                   |
| Vite           | Development and build tooling |
| Ant Design     | UI components                 |
| React Router   | Navigation                    |
| React Flow     | Relationship visualization    |
| Axios          | API communication             |
| React Markdown | Markdown report rendering     |
| Day.js         | Date and time utilities       |

### Backend

| Technology   | Purpose               |
| ------------ | --------------------- |
| Python       | Core backend language |
| FastAPI      | REST API framework    |
| SQLAlchemy   | Database ORM          |
| Pydantic     | Data validation       |
| JWT          | Authentication        |
| Pandas       | Data processing       |
| NumPy        | Numerical operations  |
| Scikit-learn | Machine learning      |
| Joblib       | Model serialization   |

### AI and RAG

| Technology            | Purpose                       |
| --------------------- | ----------------------------- |
| LangGraph             | Agent workflow orchestration  |
| LangChain             | LLM integration               |
| Google Gemini         | LLM-based investigation       |
| Sentence Transformers | Semantic embeddings           |
| TF-IDF                | Keyword retrieval             |
| Cosine Similarity     | Similarity ranking            |
| MITRE ATT&CK          | Threat intelligence knowledge |

### Database and Deployment

| Technology     | Purpose                            |
| -------------- | ---------------------------------- |
| SQLite         | Lightweight database               |
| PostgreSQL     | Relational database                |
| pgvector       | Optional vector database extension |
| Docker         | Containerization                   |
| Docker Compose | Multi-service orchestration        |
| Vercel         | Deployment configuration           |

---

## 📁 Project Structure

```text
CyberSleuth/
│
├── api/
│   └── index.py
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── auth.py
│   │   │   ├── events.py
│   │   │   ├── alerts.py
│   │   │   └── incidents.py
│   │   │
│   │   ├── core/
│   │   ├── detection/
│   │   │   ├── anomaly.py
│   │   │   └── rules.py
│   │   │
│   │   ├── models/
│   │   ├── rag/
│   │   │   ├── agent.py
│   │   │   ├── knowledge_base.py
│   │   │   └── retriever.py
│   │   │
│   │   ├── schemas/
│   │   ├── scripts/
│   │   ├── tests/
│   │   └── main.py
│   │
│   ├── Dockerfile
│   ├── requirements.txt
│   └── .env.example
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── hooks/
│   │   ├── pages/
│   │   ├── services/
│   │   └── types/
│   │
│   ├── package.json
│   ├── vite.config.ts
│   └── Dockerfile
│
├── model/
│   ├── train_model.py
│   ├── predict.py
│   ├── requirements.txt
│   └── Dockerfile
│
├── software_system/
│   ├── app/
│   │   ├── main.py
│   │   └── utils.py
│   ├── requirements.txt
│   └── Dockerfile
│
├── CyberSleuth_Synthetic_Dataset/
│   ├── all_events.csv
│   ├── all_events.json
│   ├── benign_events.json
│   ├── suspicious_events.json
│   ├── invalid_input_events.json
│   ├── adversarial_input_events.json
│   ├── build_datasets.py
│   └── README MAIN.md
│
├── docker-compose.yml
├── requirements.txt
├── vercel.json
└── LICENSE
```

---

## ⚙️ Getting Started

Follow these steps to run CyberSleuth locally.

### Prerequisites

Make sure the following software is installed:

- Python 3.11 or compatible Python version.
- Node.js and npm.
- Git.
- Docker Desktop (recommended for containerized execution).
- PostgreSQL (if running the backend without Docker).

### 1. Clone the Repository

```bash
git clone https://github.com/Yagy190/CyberSleuth.git

cd CyberSleuth
```

### 2. Backend Setup

Navigate to the backend directory:

```bash
cd backend
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it.

**Windows PowerShell:**

```powershell
venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create your environment configuration:

```bash
cp .env.example .env
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Configure the environment variables before starting the application.

Run the backend:

```bash
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Backend:

```text
http://localhost:8000
```

### 3. Frontend Setup

Open another terminal and navigate to the frontend:

```bash
cd frontend
```

Install dependencies:

```bash
npm install
```

Start the development server:

```bash
npm run dev
```

Frontend:

```text
http://localhost:5173
```

### 4. Access the Application

Open the frontend in your browser:

```text
http://localhost:5173
```

The backend API documentation is available at:

```text
http://localhost:8000/docs
```

---

## 🔐 Environment Configuration

The backend uses environment variables for database configuration, authentication, and AI integration.

Create a `.env` file inside the `backend` directory using `.env.example` as the template.

Example configuration:

```env
# Database
DB_URL=sqlite:///./cybersleuth.db

# Authentication
SECRET_KEY=your_secure_random_secret_key
ACCESS_TOKEN_EXPIRE_MINUTES=60

# AI / RAG
GEMINI_API_KEY=
MOCK_LLM=true

EMBED_MODEL=all-MiniLM-L6-v2
RAG_TOP_K=5

# Application
DEBUG=false
```

### Configuration Details

| Variable                    | Description                          |
| --------------------------- | ------------------------------------ |
| DB_URL                      | Database connection string           |
| SECRET_KEY                  | JWT signing secret                   |
| ACCESS_TOKEN_EXPIRE_MINUTES | JWT expiration time                  |
| GEMINI_API_KEY              | Google Gemini API key                |
| MOCK_LLM                    | Enables deterministic mock responses |
| EMBED_MODEL                 | Sentence Transformer model           |
| RAG_TOP_K                   | Number of retrieved knowledge chunks |
| DEBUG                       | Application debug mode               |

**Note:** SQLite is suitable for local development. For persistent production deployments, configure an appropriate managed database and database connection.

The optional Sentence Transformer and Gemini integrations require their corresponding packages to be installed.

---

## 🐳 Running with Docker

CyberSleuth includes Dockerfiles and a Docker Compose configuration for running the frontend, backend, and PostgreSQL database together.

### Start Services

From the repository root:

```bash
docker compose up --build
```

### Available Services

| Service           | Local URL                                                |
| ----------------- | -------------------------------------------------------- |
| Frontend          | [http://localhost:5173](http://localhost:5173)           |
| Backend           | [http://localhost:8000](http://localhost:8000)           |
| API Documentation | [http://localhost:8000/docs](http://localhost:8000/docs) |
| PostgreSQL        | localhost:5432                                           |

### Stop Services

```bash
docker compose down
```

To remove the database volume as well:

```bash
docker compose down -v
```

**Warning:** Removing volumes deletes persisted database data. The credentials in the supplied Compose configuration are development defaults and must be changed before production use.

---

## 🔌 API Documentation

CyberSleuth provides REST APIs through FastAPI.

The main API routes are organized under:

```text
/api/v1/
```

### Authentication APIs

| Method | Endpoint                | Description           |
| ------ | ----------------------- | --------------------- |
| POST   | `/api/v1/auth/register` | Register a user       |
| POST   | `/api/v1/auth/login`    | Authenticate a user   |
| GET    | `/api/v1/auth/me`       | Retrieve current user |

### Event APIs

| Method | Endpoint                    | Description                            |
| ------ | --------------------------- | -------------------------------------- |
| POST   | `/api/v1/events/ingest`     | Bulk ingest security events            |
| GET    | `/api/v1/events`            | Retrieve security events               |
| GET    | `/api/v1/events/{event_id}` | Retrieve an individual event           |
| POST   | `/api/v1/events/search`     | Search events using structured filters |

### Alert APIs

| Method | Endpoint                    | Description            |
| ------ | --------------------------- | ---------------------- |
| GET    | `/api/v1/alerts`            | Retrieve alerts        |
| GET    | `/api/v1/alerts/{alert_id}` | Retrieve alert details |
| PATCH  | `/api/v1/alerts/{alert_id}` | Update alert status    |

### Incident APIs

| Method | Endpoint                                   | Description               |
| ------ | ------------------------------------------ | ------------------------- |
| POST   | `/api/v1/incidents/run`                    | Start an AI investigation |
| GET    | `/api/v1/incidents`                        | Retrieve incidents        |
| GET    | `/api/v1/incidents/{incident_id}`          | Retrieve incident details |
| GET    | `/api/v1/incidents/{incident_id}/graph`    | Retrieve incident graph   |
| POST   | `/api/v1/incidents/{incident_id}/feedback` | Submit analyst feedback   |

### Health Check

```http
GET /api/v1/health
```

Example response:

```json
{
  "status": "ok",
  "version": "1.0.0"
}
```

For interactive API exploration, visit:

```text
http://localhost:8000/docs
```

---

## 🧪 Synthetic Security Dataset

CyberSleuth includes a dedicated synthetic security dataset for defensive testing and development.

Dataset directory:

```text
CyberSleuth_Synthetic_Dataset/
```

### Dataset Categories

| Dataset                       | Purpose                                    |
| ----------------------------- | ------------------------------------------ |
| all_events.csv                | Combined security event records            |
| all_events.json               | Combined JSON event records                |
| benign_events.json            | Normal activity scenarios                  |
| suspicious_events.json        | Suspicious activity scenarios              |
| invalid_input_events.json     | Malformed input testing                    |
| adversarial_input_events.json | Prompt-injection and untrusted-log testing |

### Dataset Characteristics

- Fictional usernames and hosts.
- Documentation-range IP addresses.
- Benign and suspicious event scenarios.
- Structured security event records.
- Invalid input scenarios.
- Adversarial instruction-like log content.

The dataset is intended for controlled experimentation and defensive testing.

A suspicious label represents a scenario that should be investigated; it does not independently prove that a compromise has occurred.

See the dataset documentation:

`CyberSleuth_Synthetic_Dataset/README MAIN.md`

---

## ☁️ Deployment

CyberSleuth includes a Vercel deployment configuration.

The root `vercel.json` defines frontend and backend routing.

### Deployment Components

**Frontend**

- Framework: Vite.
- Root directory: `frontend`.
- Build command: `npm run build`.
- Output directory: `dist`.

**Backend**

- Framework: FastAPI.
- Root directory: `backend`.
- Entry point: `main:app`.

### Deployment Configuration

The application uses routing rules to direct:

- `/api/*` requests to the backend.
- `/docs` requests to FastAPI documentation.
- `/redoc` requests to ReDoc.
- `/openapi.json` requests to the backend.
- Other frontend routes to the React application.

### Important Deployment Notes

The supplied serverless entry point configures SQLite under `/tmp` and enables mock LLM mode by default.

This is suitable for a lightweight demonstration, but `/tmp` storage is ephemeral in serverless environments.

For production deployments, configure:

- A persistent external database.
- Secure environment variables.
- A production JWT secret.
- Appropriate CORS restrictions.
- External model and embedding dependencies.
- Background job infrastructure if investigations need durable execution.

Review the deployment configuration and runtime compatibility before publishing a production deployment.

---

## 🔒 Security Considerations

CyberSleuth is designed as a defensive cybersecurity research and investigation project.

Important security practices:

- Never commit API keys, passwords, or production secrets.
- Use environment variables for sensitive configuration.
- Restrict CORS origins in production.
- Use HTTPS for deployed environments.
- Apply appropriate authentication and authorization.
- Validate uploaded and ingested event data.
- Treat security logs as untrusted input.
- Do not interpret anomaly scores as definitive evidence of compromise.
- Review AI-generated findings before taking operational action.

AI-generated investigation reports should assist human analysts, not replace security validation and incident response procedures.

---

## 🚀 Future Improvements

Potential directions for extending CyberSleuth include:

- [ ] Expand MITRE ATT&CK knowledge coverage.
- [ ] Improve semantic retrieval and RAG evaluation.
- [ ] Add more security event ingestion formats.
- [ ] Integrate additional threat intelligence sources.
- [ ] Introduce advanced event correlation.
- [ ] Improve anomaly detection using larger datasets.
- [ ] Add independent model validation and benchmarking.
- [ ] Implement role-based access control.
- [ ] Add persistent background investigation workers.
- [ ] Improve evidence citations in generated reports.
- [ ] Add automated security testing and CI/CD.
- [ ] Introduce real-time monitoring and alert notifications.

---

## 🤝 Contributing

Contributions, suggestions, and improvements are welcome.

To contribute:

1. Fork the repository.
2. Create a new feature branch.

```bash
git checkout -b feature/your-feature-name
```

3. Make your changes.
4. Commit your changes.

```bash
git add .
git commit -m "Add: your feature description"
```

5. Push your branch.

```bash
git push origin feature/your-feature-name
```

6. Open a Pull Request.

Please ensure that sensitive credentials and private security data are not included in contributions.

---

## 📜 License

This project is distributed under the **Eclipse Public License 2.0 (EPL-2.0)**.

See the [LICENSE](LICENSE) file for the complete license terms.

---

## 👨‍💻 Author

**Yagy190**

GitHub: [@Yagy190](https://github.com/Yagy190)

Project: [CyberSleuth AI](https://github.com/Yagy190/CyberSleuth)

---

\<p align="center">
&#x20; \<b>CyberSleuth AI — Making Cybersecurity Investigation Smarter.\</b>
\</p>

\<p align="center">
&#x20; ⭐ If you find this project interesting, consider giving the repository a star!
\</p>
