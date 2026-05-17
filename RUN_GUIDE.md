# How to Run CyberShield 🛡️

CyberShield is a full-stack, AI-powered multi-attack detection system. To run it locally, you need to start **three separate things** in three different terminal windows. 

If this is your first time setting up the email system, **do not forget** to configure `backend/.env` with your Gmail address and 16-letter App Password!

Here is the exact step-by-step process to run your project from a completely fresh start:

---

### Terminal 1: Start the Backend API (FastAPI)
The backend holds the AI Model and the Security Agent. It must be started first.
1. Open PowerShell.
2. Navigate to the backend folder:
   ```powershell
   cd "C:\Users\sujal\OneDrive\Documents\main project\cybershield\backend"
   ```
3. Activate the virtual environment:
   ```powershell
   & "..\venv\Scripts\Activate.ps1"
   ```
   *(If this gives an error, you can skip activation and use the direct path below:)*
   ```powershell
   & "..\venv\Scripts\python.exe" -m uvicorn main:app --reload --port 8000
   ```
4. Wait for it to say `✅ ML models loaded successfully!` and `Uvicorn running on http://127.0.0.1:8000`. Leave this terminal open.

---

### Terminal 2: Start the Frontend Dashboard (React/Next.js)
The frontend is the visual dark-mode UI where you can monitor the attacks live.
1. Open a **new** PowerShell tab or window.
2. Navigate to the frontend folder:
   ```powershell
   cd "C:\Users\sujal\OneDrive\Documents\main project\cybershield\frontend"
   ```
3. Start the Next.js development server:
   ```powershell
   npm run dev
   ```
4. Once it says `Ready in ...ms`, open your web browser and go to `http://localhost:3000`. Leave this terminal open.

---

### Terminal 3: Start the Traffic Simulator
The simulator generates live network traffic (both Benign flows and Attacks like DDoS/PortScans) and fires it at the API so the dashboard lights up.
1. Open a **third** PowerShell tab or window.
2. Navigate to the backend folder:
   ```powershell
   cd "C:\Users\sujal\OneDrive\Documents\main project\cybershield\backend"
   ```
3. Run the simulator script directly:
   ```powershell
   & "..\venv\Scripts\python.exe" simulator.py
   ```
4. To stop the simulation, press `Ctrl+C` in this terminal. When you do, it will compile a summary of everything it blocked and email it to the credentials in your `.env` file!
