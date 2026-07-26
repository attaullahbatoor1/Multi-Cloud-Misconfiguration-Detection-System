# Multi-Cloud Misconfiguration Detection System (MDS)

A comprehensive platform for detecting and managing security misconfigurations across AWS and Azure cloud environments. MDS provides automated scanning, real-time threat detection, audit logging, and detailed reporting capabilities.

## 🎯 Overview

The Multi-Cloud Misconfiguration Detection System is an enterprise-grade security solution that continuously monitors your AWS and Azure infrastructure for configuration vulnerabilities, compliance violations, and security risks. With an intuitive dashboard, detailed findings reports, and actionable insights, MDS helps organizations maintain a secure cloud posture.

## ✨ Key Features

- **Multi-Cloud Support**: Native integration with AWS and Azure cloud providers
- **Automated Scanning**: Schedule and run security scans across your cloud infrastructure
- **Real-Time Detection**: Advanced rules engine for detecting misconfigurations and security issues
- **Comprehensive Findings**: Detailed analysis of detected issues with severity levels (Critical, High, Medium, Low)
- **Audit Logging**: Complete audit trail of all system activities and user actions
- **Interactive Dashboard**: Real-time visualization of security posture and key metrics
- **Report Generation**: Generate PDF and Excel reports for compliance and stakeholder communication
- **Account Management**: Multi-account support with flexible configuration options
- **Encryption**: Secure credential storage with industry-standard encryption
- **RESTful API**: Fully documented API for integration with external systems

## 🏗️ Architecture

### System Components

```
┌─────────────────────────────────────────────────────────────┐
│                        Frontend (React)                      │
│  Dashboard │ Accounts │ Scans │ Findings │ Audit Logs │ Reports
└────────────────────────────┬────────────────────────────────┘
                             │
                    REST API (FastAPI)
                             │
┌─────────────────────────────┴────────────────────────────────┐
│                        Backend Services                       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐       │
│  │   Accounts   │  │   Scan       │  │  Findings    │       │
│  │   Service    │  │   Service    │  │  Service     │       │
│  └──────────────┘  └──────────────┘  └──────────────┘       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐       │
│  │   Audit      │  │  Dashboard   │  │   Report     │       │
│  │   Service    │  │   Service    │  │   Service    │       │
│  └──────────────┘  └──────────────┘  └──────────────┘       │
└──────────────────────────┬───────────────────────────────────┘
                           │
        ┌──────────────────┼──────────────────┐
        │                  │                  │
   Detection Engine   Normalization      Database
   ┌──────────────┐   Module         (MongoDB)
   │ AWS Rules    │
   │ Azure Rules  │
   │ Engine Logic │
   └──────────────┘
        │                  │
   ┌────┴──────────┬───────┴────────┐
   │               │                 │
AWS Connector   Azure Connector  External
   │               │            Services
```

### Technology Stack

| Layer | Technology |
|-------|-----------|
| **Frontend** | React 19, React Router, Chart.js, Axios |
| **Backend** | FastAPI, Uvicorn, Pydantic |
| **Database** | MongoDB 7 |
| **Cloud SDKs** | boto3 (AWS), azure-identity, azure-mgmt-* (Azure) |
| **Authentication** | Python-Jose, Passlib with bcrypt |
| **Report Generation** | ReportLab (PDF), OpenPyXL (Excel) |
| **Testing** | Pytest, Pytest-asyncio, pytest-cov |
| **Containerization** | Docker, Docker Compose |

## 📋 Prerequisites

- **Docker** and **Docker Compose** (recommended for quick setup)
- **Python 3.9+** (for local development)
- **Node.js 16+** (for frontend development)
- **AWS Account** with appropriate IAM permissions
- **Azure Subscription** with necessary permissions
- **.env file** with cloud credentials and configuration

## 🚀 Quick Start

### Option 1: Docker Compose (Recommended)

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd multi-cloud-mds
   ```

2. **Create environment configuration**
   ```bash
   cp .env.example .env
   # Edit .env with your AWS and Azure credentials
   ```

3. **Start the application**
   ```bash
   cd infrastructure
   docker-compose up -d
   ```

4. **Access the application**
   - Frontend: `http://localhost`
   - Backend API: `http://localhost:8000`
   - API Documentation: `http://localhost:8000/docs`

### Option 2: Local Development

#### Backend Setup
```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Create .env file with configuration
# Start MongoDB separately (ensure it's running on localhost:27017)

# Run the application
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

#### Frontend Setup
```bash
cd frontend

# Install dependencies
npm install

# Start the development server
npm start

# Access at http://localhost:3000
```

## 📁 Project Structure

```
multi-cloud-mds/
├── backend/                          # Python FastAPI backend
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                 # Application entry point
│   │   ├── config.py               # Configuration management
│   │   ├── database.py             # MongoDB connection
│   │   ├── connectors/             # Cloud provider connectors
│   │   │   ├── aws_connector.py
│   │   │   └── azure_connector.py
│   │   ├── detection/              # Detection engine
│   │   │   ├── engine.py
│   │   │   └── rules/              # Detection rules
│   │   │       ├── aws_*.py
│   │   │       └── azure_*.py
│   │   ├── normalization/          # Data normalization
│   │   ├── routers/                # API endpoints
│   │   │   ├── accounts.py
│   │   │   ├── scans.py
│   │   │   ├── findings.py
│   │   │   ├── audit.py
│   │   │   ├── dashboard.py
│   │   │   └── reports.py
│   │   ├── services/               # Business logic
│   │   ├── schemas/                # Pydantic models
│   │   └── utils/                  # Utilities
│   ├── tests/                      # Test suite
│   ├── Dockerfile
│   ├── requirements.txt
│   └── pytest.ini
│
├── frontend/                         # React frontend
│   ├── src/
│   │   ├── components/             # Reusable components
│   │   ├── pages/                  # Page components
│   │   ├── context/                # React context (theme)
│   │   ├── hooks/                  # Custom hooks
│   │   ├── api/                    # API client
│   │   ├── utils/                  # Utility functions
│   │   ├── __tests__/              # Component tests
│   │   ├── __mocks__/              # Test mocks
│   │   └── App.js                  # Main app component
│   ├── public/                     # Static files
│   ├── build/                      # Production build
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── package.json
│   └── README.md
│
├── infrastructure/
│   ├── docker-compose.yml          # Docker Compose configuration
│   └── .env                        # Environment variables
│
├── docs/                           # Documentation
├── README.md                       # This file
└── .env.example                   # Example environment file
```

## 🔌 Environment Configuration

Create a `.env` file in the root directory:

```bash
# MongoDB
MONGODB_URI=mongodb://localhost:27017
DB_NAME=mds_db

# AWS Configuration
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=your_aws_key
AWS_SECRET_ACCESS_KEY=your_aws_secret

# Azure Configuration
AZURE_SUBSCRIPTION_ID=your_subscription_id
AZURE_TENANT_ID=your_tenant_id
AZURE_CLIENT_ID=your_client_id
AZURE_CLIENT_SECRET=your_client_secret

# Security
SECRET_KEY=your_secret_key_for_jwt
ALGORITHM=HS256

# API Configuration
API_HOST=0.0.0.0
API_PORT=8000
DEBUG=False
```

## 📚 API Documentation

Once the backend is running, visit `http://localhost:8000/docs` for interactive Swagger API documentation.

### Key API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/accounts` | GET/POST | Manage cloud accounts |
| `/api/scans` | GET/POST | List and create scans |
| `/api/scans/{scan_id}/start` | POST | Start a scan |
| `/api/findings` | GET | List detected findings |
| `/api/findings/{finding_id}` | GET | Get finding details |
| `/api/audit` | GET | View audit logs |
| `/api/dashboard` | GET | Get dashboard metrics |
| `/api/reports/generate` | POST | Generate report |

## 🧪 Testing

### Run Backend Tests
```bash
cd backend

# Run all tests
pytest

# Run with coverage
pytest --cov=app tests/

# Run specific test file
pytest tests/test_detection_rules.py

# Run with verbose output
pytest -v
```

### Run Frontend Tests
```bash
cd frontend

# Run tests
npm test

# Run with coverage
npm test -- --coverage
```

## 🔐 Security Considerations

- **Credential Encryption**: Cloud credentials are encrypted and stored securely
- **JWT Authentication**: API endpoints are protected with JWT tokens
- **Input Validation**: All inputs are validated using Pydantic models
- **CORS Configuration**: Properly configured CORS for cross-origin requests
- **Rate Limiting**: Recommended to implement rate limiting in production
- **HTTPS**: Use HTTPS in production environments
- **Secret Management**: Never commit `.env` files or credentials to version control

## 🐳 Docker Deployment

### Build Images Manually
```bash
# Backend
cd backend
docker build -t mds-backend:latest .

# Frontend
cd frontend
docker build -t mds-frontend:latest .
```

### Deploy with Docker Compose
```bash
cd infrastructure
docker-compose up -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

## 📊 Dashboard Features

- **Overview**: Real-time security posture summary
- **Accounts**: Manage connected cloud accounts
- **Scans**: Schedule and monitor security scans
- **Findings**: View and filter security findings by severity and resource type
- **Audit Logs**: Track all system activities and user actions
- **Reports**: Generate and export findings reports in PDF and Excel formats

## 🔄 Detection Rules

### AWS Rules
- IAM policy misconfigurations
- Network security group violations
- S3 bucket public access issues
- And more...

### Azure Rules
- Network security group misconfigurations
- Storage account access violations
- Compute resource configuration issues
- And more...

Rules are extensible and can be customized based on organizational requirements.

## 🛠️ Development

### Code Style
- Python: PEP 8 (checked with flake8/pylint)
- JavaScript/React: ESLint configuration included

### Adding New Features
1. Create feature branch: `git checkout -b feature/feature-name`
2. Make changes and add tests
3. Ensure all tests pass
4. Submit pull request

### Extending Detection Rules
1. Create new rule file in `backend/app/detection/rules/`
2. Implement rule class inheriting from base rule
3. Register rule in the detection engine
4. Add tests for the new rule

## 📖 Documentation

- Frontend documentation: See [frontend/README.md](frontend/README.md)
- API documentation: Available at `/docs` endpoint when running backend
- Architecture details: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## 🐛 Troubleshooting

### MongoDB Connection Issues
- Ensure MongoDB is running: `docker ps` (for Docker) or check local MongoDB service
- Verify connection string in `.env`

### AWS/Azure Connection Issues
- Verify credentials in `.env`
- Check IAM/RBAC permissions
- Ensure security groups/firewalls allow outbound connections

### Frontend Not Loading
- Clear browser cache
- Ensure backend API is accessible from frontend
- Check browser console for errors
- Verify API_HOST configuration

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a pull request

## 📄 License

[Add your license here]

## 📧 Support

For issues, questions, or feature requests, please open an issue in the repository.

## 🎯 Roadmap

- [ ] Additional cloud providers (GCP, OCI)
- [ ] Advanced ML-based anomaly detection
- [ ] Automated remediation capabilities
- [ ] Custom rule builder UI
- [ ] Advanced RBAC and multi-tenancy
- [ ] Integration with SIEM platforms

---

**Last Updated**: June 2026
**Version**: 1.0.0