# Meetly

![Project Status](https://img.shields.io/badge/Status-Completed-success) ![Python](https://img.shields.io/badge/Python-3.12-blue) ![Django](https://img.shields.io/badge/Django-5.2-green) ![WebSockets](https://img.shields.io/badge/WebSockets-Channels-orange) ![Security](https://img.shields.io/badge/Security-E2EE-red)

A robust, highly scalable, and secure real-time messaging platform engineered with Django, Django Channels (WebSockets), and End-to-End Encryption (E2EE). Designed with modern architectural patterns, this application supports real-time communication, group management, and secure cryptographic file/message exchanges. 

![Application Dashboard](screenshot/Screenshot%20from%202026-06-20%2017-42-59.png)

## 🚀 Key Features

- **Real-Time Communication**: Instant messaging powered by WebSockets utilizing `Django Channels` and a `Redis` message broker backend.
- **End-to-End Encryption (E2EE)**: Messages and files are securely encrypted client-side using advanced cryptographic standards, ensuring data privacy and integrity.
- **Group Channels & Workspaces**: Support for collaborative group chats with dedicated member management and administrative privileges.
- **Robust REST API**: Built on `Django REST Framework (DRF)` to decouple the front-end logic from back-end services.
- **Advanced Search & Filtering**: Optimized searching for active users, chat history, and specific message content.
- **Admin Dashboard & Analytics**: Comprehensive management interface for administrators to approve users, manage feedback, and oversee platform activity.
- **Production-Ready Static Delivery**: Optimized static file handling utilizing `Whitenoise` for fast asset delivery in cloud deployments.

---

## 🛠️ Technology Stack & Architecture

### Backend Core
- **Framework**: Django 5.2, Python 3.12
- **API Architecture**: Django REST Framework (DRF)
- **Asynchronous Protocol**: ASGI (`daphne`), Django Channels
- **Message Broker**: Redis (`channels-redis`)
- **Database Engine**: PostgreSQL (`psycopg`) / SQLite (Local)

### Security & Cryptography
- **Encryption Libraries**: `cryptography`, `pyOpenSSL`
- **Key Management**: Secure asymmetric key distribution (Public/Private key pairs) and encrypted backup recovery API.
- **Authentication**: JWT / Session-based secure authentication protocols with custom backend middlewares.

### Frontend & UI
- **Design System**: Vanilla HTML5, CSS3, JavaScript (ES6)
- **Asynchronous UI**: Heavy reliance on `fetch` API for smooth, single-page-application (SPA) like transitions.
- **Responsive Layout**: Designed to be completely adaptable across Mobile, Tablet, and Desktop screen real estates.

---

## 📸 Gallery

<details>
<summary><b>Click to expand and view more application screenshots</b></summary>
<br>

*Login & Authentication Flow*
![Login](screenshot/Screenshot%20from%202026-06-20%2017-43-04.png)

*Chat Interface & E2E Encryption Details*
![Chat](screenshot/Screenshot%20from%202026-06-20%2017-43-25.png)

*Search and Contact Directory*
![Directory](screenshot/Screenshot%20from%202026-06-20%2017-43-44.png)

*User Settings & Security Backup*
![Settings](screenshot/Screenshot%20from%202026-06-20%2017-44-03.png)

</details>

---

## ⚙️ Installation & Local Setup

If you wish to run the project locally for testing or contribution:

1. **Clone the repository**:
   ```bash
   git clone https://github.com/kirtanmakwana/meetly.git
   cd meetly
   ```

2. **Create a virtual environment & install dependencies**:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows use: venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. **Configure the environment**:
   - Ensure a local instance of Redis is running on your machine on port `6379`.
   - Apply the necessary database migrations:
     ```bash
     python manage.py migrate
     ```

4. **Run the application**:
   - Start the ASGI server utilizing Daphne:
     ```bash
     daphne -p 8000 chatproj.asgi:application
     ```
   - Alternatively, use the Django development server:
     ```bash
     python manage.py runserver
     ```


---
*Maintained and developed by Kirtan Makwana*
