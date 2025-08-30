#!/usr/bin/env python3
"""
Advanced Phishing URL Detection Application
==========================================
A comprehensive Python application for detecting phishing websites.
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import urllib.parse as urlparse
import socket
import datetime
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import sqlite3
from threading import Thread
import warnings
warnings.filterwarnings('ignore')

class URLFeatureExtractor:
    def __init__(self):
        self.features = {}

    def extract_all_features(self, url):
        self.features = {}
        try:
            parsed_url = urlparse.urlparse(url)
            domain = parsed_url.netloc
            path = parsed_url.path
            query = parsed_url.query

            # 25 URL features for analysis
            self.features['url_length'] = len(url)
            self.features['num_dots'] = url.count('.')
            self.features['num_hyphens'] = url.count('-')
            self.features['num_underscores'] = url.count('_')
            self.features['num_slashes'] = url.count('/')
            self.features['num_question_marks'] = url.count('?')
            self.features['num_equal_signs'] = url.count('=')
            self.features['num_ampersands'] = url.count('&')
            self.features['has_at_symbol'] = 1 if '@' in url else 0
            self.features['domain_length'] = len(domain)
            self.features['is_ip_address'] = self.is_ip_address(domain)

            domain_parts = domain.split('.')
            self.features['num_subdomains'] = max(0, len(domain_parts) - 2) if domain else 0
            self.features['has_https'] = 1 if parsed_url.scheme == 'https' else 0

            port = parsed_url.port
            self.features['has_non_standard_port'] = 1 if port and port not in [80, 443] else 0
            self.features['path_length'] = len(path)
            self.features['num_directories'] = len([p for p in path.split('/') if p])

            suspicious_keywords = ['secure', 'account', 'update', 'confirm', 'login', 'signin', 
                                 'bank', 'verification', 'suspended', 'limited', 'alert', 'verify']
            self.features['has_suspicious_keywords'] = 1 if any(keyword in url.lower() for keyword in suspicious_keywords) else 0
            self.features['domain_has_digits'] = 1 if any(char.isdigit() for char in domain) else 0

            tld = self.extract_tld(domain)
            legitimate_tlds = ['com', 'org', 'net', 'gov', 'edu', 'mil']
            self.features['has_legitimate_tld'] = 1 if tld in legitimate_tlds else 0

            shortening_services = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'short.link']
            self.features['is_shortened_url'] = 1 if any(service in domain for service in shortening_services) else 0

            self.features['query_length'] = len(query)
            self.features['num_query_params'] = len(query.split('&')) if query else 0
            self.features['has_consecutive_dots'] = 1 if '..' in domain else 0

            suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'click', 'download', 'zip']
            self.features['has_suspicious_tld'] = 1 if tld in suspicious_tlds else 0

            digit_count = sum(1 for char in url if char.isdigit())
            self.features['digit_percentage'] = (digit_count / len(url)) * 100 if url else 0

        except Exception as e:
            print(f"Feature extraction error: {e}")
            # Set default values for all features
            default_features = {
                'url_length': 0, 'num_dots': 0, 'num_hyphens': 0, 'num_underscores': 0,
                'num_slashes': 0, 'num_question_marks': 0, 'num_equal_signs': 0, 'num_ampersands': 0,
                'has_at_symbol': 0, 'domain_length': 0, 'is_ip_address': 0, 'num_subdomains': 0,
                'has_https': 0, 'has_non_standard_port': 0, 'path_length': 0, 'num_directories': 0,
                'has_suspicious_keywords': 0, 'domain_has_digits': 0, 'has_legitimate_tld': 0,
                'is_shortened_url': 0, 'query_length': 0, 'num_query_params': 0,
                'has_consecutive_dots': 0, 'has_suspicious_tld': 0, 'digit_percentage': 0
            }
            self.features.update(default_features)

        return self.features

    def is_ip_address(self, domain):
        """Check if domain is an IP address"""
        try:
            socket.inet_aton(domain)
            return 1
        except:
            return 0

    def extract_tld(self, domain):
        """Extract top-level domain"""
        try:
            parts = domain.split('.')
            return parts[-1] if len(parts) > 1 else ''
        except:
            return ''

class RuleBasedDetector:
    """Rule-based phishing detection system"""

    def __init__(self):
        self.phishing_indicators = []

    def detect_phishing(self, url, features):
        """Detect phishing using predefined rules"""
        score = 0
        indicators = []

        # Rule 1: Long URL
        if features['url_length'] > 75:
            score += 10
            indicators.append("Long URL (>75 characters)")

        # Rule 2: @ symbol
        if features['has_at_symbol']:
            score += 20
            indicators.append("Contains '@' symbol")

        # Rule 3: IP address as domain
        if features['is_ip_address']:
            score += 25
            indicators.append("Domain is IP address")

        # Rule 4: No HTTPS
        if not features['has_https']:
            score += 5
            indicators.append("No HTTPS encryption")

        # Rule 5: Too many subdomains
        if features['num_subdomains'] > 3:
            score += 15
            indicators.append("Too many subdomains")

        # Rule 6: Suspicious keywords
        if features['has_suspicious_keywords']:
            score += 15
            indicators.append("Contains suspicious keywords")

        # Rule 7: URL shortening service
        if features['is_shortened_url']:
            score += 10
            indicators.append("URL shortening service detected")

        # Rule 8: Domain contains digits
        if features['domain_has_digits']:
            score += 8
            indicators.append("Domain contains digits")

        # Rule 9: Suspicious TLD
        if features['has_suspicious_tld']:
            score += 12
            indicators.append("Suspicious top-level domain")

        # Rule 10: Non-standard port
        if features['has_non_standard_port']:
            score += 10
            indicators.append("Non-standard port number")

        self.phishing_indicators = indicators
        return score

class PhishingMLModel:
    """Machine Learning model for phishing detection"""

    def __init__(self):
        self.model = RandomForestClassifier(n_estimators=100, random_state=42, max_depth=10)
        self.feature_names = []
        self.is_trained = False

    def generate_training_data(self, n_samples=1000):
        """Generate synthetic training data"""
        print("Generating training data...")
        np.random.seed(42)

        n_legitimate = n_samples // 2
        all_data = []

        # Define feature names
        feature_names = ['url_length', 'num_dots', 'num_hyphens', 'num_underscores', 'num_slashes',
                        'num_question_marks', 'num_equal_signs', 'num_ampersands', 'has_at_symbol',
                        'domain_length', 'is_ip_address', 'num_subdomains', 'has_https',
                        'has_non_standard_port', 'path_length', 'num_directories', 'has_suspicious_keywords',
                        'domain_has_digits', 'has_legitimate_tld', 'is_shortened_url', 'query_length',
                        'num_query_params', 'has_consecutive_dots', 'has_suspicious_tld', 'digit_percentage']

        self.feature_names = feature_names

        # Generate legitimate samples (label = 0)
        for _ in range(n_legitimate):
            features = [
                max(10, np.random.normal(40, 15)),    # url_length - shorter
                max(0, np.random.poisson(2)),         # num_dots - fewer
                max(0, np.random.poisson(1)),         # num_hyphens
                max(0, np.random.poisson(0.5)),       # num_underscores
                max(0, np.random.poisson(3)),         # num_slashes
                np.random.binomial(1, 0.3),           # num_question_marks
                max(0, np.random.poisson(1)),         # num_equal_signs
                max(0, np.random.poisson(0.5)),       # num_ampersands
                np.random.binomial(1, 0.05),          # has_at_symbol - rare
                max(0, np.random.normal(15, 5)),      # domain_length
                np.random.binomial(1, 0.01),          # is_ip_address - very rare
                max(0, np.random.poisson(1)),         # num_subdomains
                np.random.binomial(1, 0.7),           # has_https - common
                np.random.binomial(1, 0.1),           # has_non_standard_port
                max(0, np.random.normal(20, 10)),     # path_length
                max(0, np.random.poisson(2)),         # num_directories
                np.random.binomial(1, 0.1),           # has_suspicious_keywords - rare
                np.random.binomial(1, 0.2),           # domain_has_digits
                np.random.binomial(1, 0.8),           # has_legitimate_tld - common
                np.random.binomial(1, 0.05),          # is_shortened_url - rare
                max(0, np.random.poisson(10)),        # query_length
                max(0, np.random.poisson(2)),         # num_query_params
                np.random.binomial(1, 0.01),          # has_consecutive_dots - very rare
                np.random.binomial(1, 0.05),          # has_suspicious_tld - rare
                max(0, min(100, np.random.normal(5, 3))), # digit_percentage
                0  # label: legitimate
            ]
            all_data.append(features)

        # Generate phishing samples (label = 1)
        for _ in range(n_samples - n_legitimate):
            features = [
                max(20, np.random.normal(80, 25)),    # url_length - longer
                max(0, np.random.poisson(4)),         # num_dots - more
                max(0, np.random.poisson(3)),         # num_hyphens - more
                max(0, np.random.poisson(2)),         # num_underscores - more
                max(0, np.random.poisson(5)),         # num_slashes - more
                np.random.binomial(1, 0.6),           # num_question_marks
                max(0, np.random.poisson(3)),         # num_equal_signs - more
                max(0, np.random.poisson(2)),         # num_ampersands - more
                np.random.binomial(1, 0.3),           # has_at_symbol - more common
                max(0, np.random.normal(25, 10)),     # domain_length - longer
                np.random.binomial(1, 0.2),           # is_ip_address - more common
                max(0, np.random.poisson(3)),         # num_subdomains - more
                np.random.binomial(1, 0.4),           # has_https - less common
                np.random.binomial(1, 0.3),           # has_non_standard_port - more
                max(0, np.random.normal(40, 20)),     # path_length - longer
                max(0, np.random.poisson(4)),         # num_directories - more
                np.random.binomial(1, 0.7),           # has_suspicious_keywords - common
                np.random.binomial(1, 0.6),           # domain_has_digits - more
                np.random.binomial(1, 0.3),           # has_legitimate_tld - less
                np.random.binomial(1, 0.2),           # is_shortened_url - more
                max(0, np.random.poisson(30)),        # query_length - longer
                max(0, np.random.poisson(5)),         # num_query_params - more
                np.random.binomial(1, 0.1),           # has_consecutive_dots - more
                np.random.binomial(1, 0.4),           # has_suspicious_tld - more
                max(0, min(100, np.random.normal(15, 8))), # digit_percentage - higher
                1  # label: phishing
            ]
            all_data.append(features)

        columns = feature_names + ['label']
        df = pd.DataFrame(all_data, columns=columns)
        print(f"Generated {len(df)} samples ({n_legitimate} legitimate, {n_samples - n_legitimate} phishing)")
        return df

    def train_model(self, data=None):
        """Train the Random Forest model"""
        if data is None:
            data = self.generate_training_data(2000)

        X = data[self.feature_names]
        y = data['label']

        # Split data for training and testing
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

        print("Training Random Forest model...")
        self.model.fit(X_train, y_train)

        # Evaluate model
        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)

        print(f"Model trained successfully! Accuracy: {accuracy:.3f}")
        self.is_trained = True
        return accuracy

    def predict(self, features):
        """Make prediction on URL features"""
        if not self.is_trained:
            self.train_model()

        # Convert features dict to array
        feature_vector = []
        for feature_name in self.feature_names:
            feature_vector.append(features.get(feature_name, 0))

        feature_vector = np.array(feature_vector).reshape(1, -1)

        prediction = self.model.predict(feature_vector)[0]
        probabilities = self.model.predict_proba(feature_vector)[0]

        return prediction, probabilities

class DatabaseManager:
    """SQLite database manager for scan history"""

    def __init__(self, db_path='phishing_scans.db'):
        self.db_path = db_path
        self.init_database()

    def init_database(self):
        """Initialize the SQLite database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                result TEXT NOT NULL,
                risk_score REAL NOT NULL,
                indicators TEXT,
                scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()
        conn.close()

    def save_scan(self, url, result, risk_score, indicators):
        """Save scan result to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        indicators_str = ', '.join(indicators) if indicators else 'None'

        cursor.execute("""
            INSERT INTO scan_history (url, result, risk_score, indicators)
            VALUES (?, ?, ?, ?)
        """, (url, result, risk_score, indicators_str))

        conn.commit()
        conn.close()

    def get_history(self, limit=50):
        """Retrieve scan history from database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT url, result, risk_score, indicators, scan_time
            FROM scan_history
            ORDER BY scan_time DESC
            LIMIT ?
        """, (limit,))

        results = cursor.fetchall()
        conn.close()
        return results

class PhishingDetectorGUI:
    """Modern Tkinter GUI for the phishing detector"""

    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Advanced Phishing URL Detector")
        self.root.geometry("800x700")
        self.root.configure(bg='#f0f0f0')

        # Initialize components
        self.feature_extractor = URLFeatureExtractor()
        self.rule_detector = RuleBasedDetector()
        self.ml_model = PhishingMLModel()
        self.db_manager = DatabaseManager()

        # GUI variables
        self.url_var = tk.StringVar()
        self.result_var = tk.StringVar()

        self.setup_gui()
        self.train_model_background()

    def setup_gui(self):
        """Setup the GUI components"""
        # Main frame
        main_frame = ttk.Frame(self.root, padding="20")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        # Configure grid weights for responsiveness
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)

        # Title
        title_label = ttk.Label(main_frame, text="🔐 Advanced Phishing URL Detector", 
                               font=('Arial', 18, 'bold'))
        title_label.grid(row=0, column=0, columnspan=3, pady=(0, 20))

        # URL input section
        ttk.Label(main_frame, text="Enter URL to scan:", 
                 font=('Arial', 12)).grid(row=1, column=0, sticky=tk.W, pady=5)

        url_entry = ttk.Entry(main_frame, textvariable=self.url_var, 
                              font=('Arial', 11), width=60)
        url_entry.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=5)

        # Scan button
        scan_btn = ttk.Button(main_frame, text="🔍 Scan URL", 
                             command=self.scan_url_async)
        scan_btn.grid(row=2, column=2, padx=(10, 0), pady=5)

        # Results frame
        results_frame = ttk.LabelFrame(main_frame, text="Scan Results", padding="15")
        results_frame.grid(row=3, column=0, columnspan=3, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(20, 0))
        results_frame.columnconfigure(0, weight=1)

        # Result display
        self.result_label = ttk.Label(results_frame, textvariable=self.result_var,
                                     font=('Arial', 14, 'bold'))
        self.result_label.grid(row=0, column=0, pady=10)

        # Risk score frame
        self.risk_frame = ttk.Frame(results_frame)
        self.risk_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=10)
        self.risk_frame.columnconfigure(1, weight=1)

        ttk.Label(self.risk_frame, text="Risk Score:", 
                 font=('Arial', 11)).grid(row=0, column=0, sticky=tk.W)

        self.risk_progress = ttk.Progressbar(self.risk_frame, length=300, mode='determinate')
        self.risk_progress.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(10, 10))

        self.risk_percent_label = ttk.Label(self.risk_frame, text="0%", 
                                           font=('Arial', 11, 'bold'))
        self.risk_percent_label.grid(row=0, column=2)

        # Indicators section
        ttk.Label(results_frame, text="Phishing Indicators:", 
                 font=('Arial', 11, 'bold')).grid(row=2, column=0, sticky=tk.W, pady=(15, 5))

        self.indicators_text = scrolledtext.ScrolledText(results_frame, height=8, width=70,
                                                        font=('Arial', 10))
        self.indicators_text.grid(row=3, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=5)

        # Buttons frame
        buttons_frame = ttk.Frame(main_frame)
        buttons_frame.grid(row=4, column=0, columnspan=3, pady=(20, 0))

        ttk.Button(buttons_frame, text="📋 View History", 
                  command=self.show_history).grid(row=0, column=0, padx=(0, 10))

        ttk.Button(buttons_frame, text="🗑️ Clear Results", 
                  command=self.clear_results).grid(row=0, column=1, padx=(0, 10))

        ttk.Button(buttons_frame, text="💾 Export History", 
                  command=self.export_history).grid(row=0, column=2)

        # Status bar
        self.status_var = tk.StringVar(value="Ready to scan URLs")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var,
                              relief=tk.SUNKEN, anchor=tk.W)
        status_bar.grid(row=5, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(20, 0))

        # Bind Enter key to scan
        url_entry.bind('<Return>', lambda event: self.scan_url_async())
        self.clear_results()

    def train_model_background(self):
        """Train ML model in background thread"""
        def train():
            try:
                self.status_var.set("Training machine learning model...")
                accuracy = self.ml_model.train_model()
                self.status_var.set(f"Model trained successfully (Accuracy: {accuracy:.1%})")
            except Exception as e:
                self.status_var.set(f"Model training failed: {str(e)}")

        thread = Thread(target=train, daemon=True)
        thread.start()

    def scan_url_async(self):
        """Scan URL in background thread to avoid GUI blocking"""
        url = self.url_var.get().strip()
        if not url:
            messagebox.showwarning("Warning", "Please enter a URL to scan")
            return

        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
            self.url_var.set(url)

        def scan():
            try:
                self.status_var.set("Scanning URL...")
                self.scan_url(url)
                self.status_var.set("Scan completed")
            except Exception as e:
                self.status_var.set(f"Scan failed: {str(e)}")
                messagebox.showerror("Error", f"Failed to scan URL: {str(e)}")

        thread = Thread(target=scan, daemon=True)
        thread.start()

    def scan_url(self, url):
        """Main URL scanning logic"""
        # Extract features from URL
        features = self.feature_extractor.extract_all_features(url)

        # Rule-based detection
        rule_score = self.rule_detector.detect_phishing(url, features)
        rule_indicators = self.rule_detector.phishing_indicators.copy()

        # ML-based detection
        ml_prediction = 0
        ml_probability = [0.8, 0.2]  # Default safe values

        try:
            if self.ml_model.is_trained:
                ml_prediction, ml_probability = self.ml_model.predict(features)
        except Exception as e:
            print(f"ML prediction failed: {e}")

        # Combined risk scoring
        rule_risk = min(rule_score, 100)  # Cap at 100%
        ml_risk = ml_probability[1] * 100  # Probability of phishing * 100

        # Weight the scores (60% ML, 40% rules if ML available)
        if self.ml_model.is_trained:
            combined_risk = (0.6 * ml_risk) + (0.4 * rule_risk)
        else:
            combined_risk = rule_risk  # Use only rules if ML not available

        combined_risk = min(combined_risk, 100)

        # Determine final result
        if combined_risk >= 70:
            result = "🚨 PHISHING"
            result_color = "red"
        elif combined_risk >= 40:
            result = "⚠️ SUSPICIOUS"
            result_color = "orange"
        else:
            result = "✅ LEGITIMATE"
            result_color = "green"

        # Update GUI in main thread
        self.root.after(0, lambda: self.update_results(result, result_color, combined_risk, rule_indicators, url))

    def update_results(self, result, color, risk_score, indicators, url):
        """Update GUI with scan results"""
        # Update result label
        self.result_var.set(result)
        self.result_label.configure(foreground=color)

        # Update risk score
        self.risk_progress['value'] = risk_score
        self.risk_percent_label.configure(text=f"{risk_score:.1f}%", foreground=color)

        # Update indicators text
        self.indicators_text.delete(1.0, tk.END)
        if indicators:
            for i, indicator in enumerate(indicators, 1):
                self.indicators_text.insert(tk.END, f"{i}. {indicator}\n")
        else:
            self.indicators_text.insert(tk.END, "No significant phishing indicators found.")

        # Save scan to database
        try:
            self.db_manager.save_scan(url, result, risk_score, indicators)
        except Exception as e:
            print(f"Failed to save scan to database: {e}")

    def clear_results(self):
        """Clear all results and reset display"""
        self.result_var.set("Enter a URL above and click 'Scan URL'")
        self.result_label.configure(foreground="black")
        self.risk_progress['value'] = 0
        self.risk_percent_label.configure(text="0%", foreground="black")
        self.indicators_text.delete(1.0, tk.END)
        self.indicators_text.insert(tk.END, "Scan results will appear here...")

    def show_history(self):
        """Show scan history in new window"""
        history_window = tk.Toplevel(self.root)
        history_window.title("Scan History")
        history_window.geometry("900x500")

        # Create treeview for history display
        columns = ('URL', 'Result', 'Risk Score', 'Date')
        tree = ttk.Treeview(history_window, columns=columns, show='headings', height=20)

        # Define column headings
        tree.heading('URL', text='URL')
        tree.heading('Result', text='Result')
        tree.heading('Risk Score', text='Risk Score (%)')
        tree.heading('Date', text='Scan Date')

        # Configure column widths
        tree.column('URL', width=400)
        tree.column('Result', width=150)
        tree.column('Risk Score', width=120)
        tree.column('Date', width=180)

        # Add scrollbar
        scrollbar = ttk.Scrollbar(history_window, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)

        # Load and display history data
        history = self.db_manager.get_history(100)
        for record in history:
            url, result, risk_score, indicators, scan_time = record
            display_url = url[:60] + '...' if len(url) > 60 else url
            tree.insert('', tk.END, values=(display_url, result, f"{risk_score:.1f}", scan_time))

        # Pack widgets
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def export_history(self):
        """Export scan history to CSV file"""
        try:
            history = self.db_manager.get_history(1000)
            if not history:
                messagebox.showinfo("Info", "No scan history to export")
                return

            # Create DataFrame and export to CSV
            df = pd.DataFrame(history, columns=['URL', 'Result', 'Risk_Score', 'Indicators', 'Scan_Time'])
            filename = f"phishing_scan_history_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            df.to_csv(filename, index=False)

            messagebox.showinfo("Success", f"History exported to {filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export history: {str(e)}")

    def run(self):
        """Start the GUI application"""
        self.root.mainloop()

def main():
    """Main function to start the application"""
    print("🔐 Advanced Phishing URL Detection System")
    print("=========================================")
    print("Starting application...")

    try:
        app = PhishingDetectorGUI()
        app.run()
    except Exception as e:
        print(f"Failed to start application: {e}")
        messagebox.showerror("Error", f"Failed to start application: {e}")

if __name__ == "__main__":
    main()
