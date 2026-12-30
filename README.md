# 🛡️ TRIPHISH LENS

## 📌 About The Project

**TRIPHISH LENS** is a machine learning-based cybersecurity web application designed to detect potential phishing threats across URLs, emails, and SMS messages.

The application combines machine learning models with rule-based detection techniques to analyze suspicious content, generate risk scores, and provide detection insights through a user-friendly web interface.

It includes user authentication, a dashboard, scan history, and phishing awareness features to help users understand and identify potential cybersecurity threats.

## 🎯 Objectives

- Detect potentially malicious URLs, emails, and SMS messages.
- Apply machine learning techniques to phishing detection.
- Combine ML predictions with rule-based analysis.
- Generate risk scores and detection insights.
- Provide a simple and user-friendly web interface.
- Promote phishing awareness and cybersecurity practices.

## ✨ Features

- 🔗 **URL Phishing Detection** – Analyze URLs and identify potentially suspicious website addresses.
- 📧 **Email Phishing Detection** – Scan email content for phishing indicators.
- 📱 **SMS Phishing Detection** – Detect suspicious and potentially fraudulent text messages.
- 🤖 **Machine Learning Classification** – Use trained ML models for phishing detection.
- 🧠 **Rule-Based Analysis** – Evaluate common phishing indicators.
- 📊 **Risk Assessment** – Generate risk percentages and risk classifications.
- 🔍 **Detection Insights** – Display reasons contributing to scan results.
- 🔐 **User Authentication** – Registration, login, logout, and session management.
- 🖥️ **Dashboard** – Centralized access to scanning modules.
- 📜 **Scan History** – Review previous scan results.
- 🛡️ **Phishing Awareness** – Provide information about phishing threats and prevention.

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Backend web framework |
| HTML5 | Web page structure |
| CSS3 | UI styling |
| JavaScript | Frontend interaction |
| Bootstrap | Responsive UI components |
| SQLite | Database storage |
| Scikit-learn | Machine learning |
| Pandas | Dataset processing |
| NumPy | Numerical data processing |
| TF-IDF | Text feature extraction |
| Flask-Login | User authentication |
| Flask-SQLAlchemy | Database integration |
| Pillow | Image processing |
| Pytesseract | OCR text extraction |

## 🤖 Detection Modules

### 🔗 URL Phishing Detection

- URL feature extraction and analysis
- Rule-based suspicious URL checks
- Machine learning classification
- Risk score generation

### 📧 Email Phishing Detection

- Email text preprocessing
- TF-IDF feature extraction
- Machine learning classification
- Phishing and legitimate email prediction

### 📱 SMS Phishing Detection

- SMS text processing
- Text feature extraction
- Machine learning classification
- Suspicious message identification

## 📊 Detection Approach

TRIPHISH LENS combines machine learning predictions with rule-based analysis to assess suspicious content.

For URL scanning, the scoring approach is:

**Final Score = (40% × Rule Score) + (60% × ML Score)**

The application provides:

- Risk Percentage
- Risk Classification
- Detection Indicators
- Scan Result Details

Detection results are predictions and should not be considered a guarantee of safety or maliciousness.

## 📸 Screenshots

### Home Page
![Home Page](screenshots/home.png)<img width="1901" height="907" alt="Screenshot 2026-12-30 224352" src="https://github.com/user-attachments/assets/e0bcc51c-3c92-4ebe-8b4b-9a3b419bd908" />


### Login Page
![Login Page](screenshots/login.png)

### Registration Page
![Register Page](screenshots/register.png)

### Dashboard
![Dashboard](screenshots/dashboard.png)

### URL Scanner
![URL Scanner](screenshots/url-scanner.png)

### Email Scanner
![Email Scanner](screenshots/email-scanner.png)

### SMS Scanner
![SMS Scanner](screenshots/sms-scanner.png)

### Scan Result
![Scan Result](screenshots/result.png)

### Scan History
![Scan History](screenshots/history.png)

## Routes

The application provides the following routes for phishing detection, user authentication, scan history, and incident recovery.

| **Route** | **Methods** | **Purpose** |
|---|---|---|
| `/` | GET | Home page |
| `/url` | GET, POST | URL scanning and phishing detection |
| `/email` | GET, POST | Email scanning using text and/or screenshot |
| `/sms` | GET, POST | SMS scanning using text, optional sender, and/or screenshot |
| `/recovery` | GET, POST | Recovery guidance based on incident type |
| `/dashboard` | GET | Authenticated user dashboard |
| `/login` | Verify in `App.py` | User login |
| `/register` | Verify in `App.py` | User registration |
| `/history` | Verify in `App.py` | User scan history |


## 📂 Project Structure

```text
TRIPHISH-LENS/
│
├── App.py
├── requirements.txt
├── README.md
│
├── datasets/
│   ├── Phishing_Email.csv
│   ├── PhiUSIIL_Phishing_URL_Dataset.csv
│   └── spam.csv
│
├── ml_models/
│   ├── url_ml_model.py
│   ├── email_ml_model.py
│   └── sms_ml_model.py
│
├── models/
│   ├── url_model.pkl
│   ├── url_features.npy
│   ├── url_features_meta.json
│   ├── email_model.pkl
│   ├── sms_model.pkl
│   └── sms_threshold.json
│
├── templates/
│   ├── home.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── url.html
│   ├── email.html
│   ├── sms.html
│   ├── result.html
│   ├── history.html
│   └── help.html
│
├── static/
│   └── css/
│       ├── app.css
│       └── theme.css
│
├── tests/
│
└── utils/
```

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.13
- pip
- Git
- Tesseract OCR (for OCR functionality)

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/TRIPHISH-LENS.git
```

### 2. Navigate to Project Directory

```bash
cd TRIPHISH-LENS
```

### 3. Create Virtual Environment

```bash
python -m venv .venv
```

### 4. Activate Virtual Environment

**Windows CMD**

```bash
.venv\Scripts\activate
```

**Linux**

```bash
source .venv/bin/activate
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Configure Flask Secret Key

**Windows CMD**

```bash
set FLASK_SECRET_KEY=your-secret-key
```

**Linux**

```bash
export FLASK_SECRET_KEY=your-secret-key
```

### 7. Run the Application

```bash
python App.py
```

### 8. Open in Browser

```text
http://127.0.0.1:5000
```

## 🔒 Security Features

- Password hashing
- User authentication and session management
- Protected dashboard and scanning routes
- User-specific scan history
- Server-side scan processing

## ⚠️ Limitations

- Detection results may contain false positives and false negatives.
- A low-risk result does not guarantee that content is safe.
- Model performance depends on training data and feature quality.
- The project is intended for educational purposes and is not a replacement for enterprise security solutions.

## 🚀 Future Scope

- Integration with threat intelligence APIs
- Real-time phishing detection enhancements
- Automated security alerts
- Detailed downloadable scan reports
- Improved machine learning model evaluation
- Additional cybersecurity detection techniques

## 🎓 Learning Outcomes

- Machine Learning in Cybersecurity
- Flask Web Application Development
- Text Classification
- URL Feature Analysis
- Database Integration
- User Authentication
- Phishing Detection Techniques

## ⚖️ Disclaimer

TRIPHISH LENS is an educational cybersecurity project developed for learning and awareness purposes.

Detection results are provided for informational purposes only. The application does not guarantee complete phishing detection or protection against cyber threats.

---
