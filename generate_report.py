from fpdf import FPDF

class PDF(FPDF):
    def header(self):
        self.set_font('Arial', 'B', 16)
        self.cell(0, 10, 'Technical Security Report', 0, 1, 'C')
        self.cell(0, 10, 'Encrypted Digital Evidence Storage System', 0, 1, 'C')
        self.ln(10)

    def chapter_title(self, title):
        self.set_font('Arial', 'B', 14)
        self.set_fill_color(240, 240, 240)
        self.cell(0, 10, title, 0, 1, 'L', 1)
        self.ln(4)

    def chapter_body(self, text):
        self.set_font('Arial', '', 12)
        self.multi_cell(0, 8, text)
        self.ln()

    def code_block(self, code):
        self.set_font('Courier', '', 10)
        self.set_fill_color(245, 245, 245)
        self.multi_cell(0, 5, code, 0, 'L', 1)
        self.ln(5)

pdf = PDF()
pdf.set_auto_page_break(auto=True, margin=15)
pdf.add_page()

# Section 1
pdf.chapter_title('1. Secure User Authentication (Password Hashing)')
pdf.chapter_body('File Name: app.py\nPurpose: To secure user accounts by converting passwords into cryptographic fingerprints.\nMethod: PBKDF2 with SHA-256 (via werkzeug.security)')
pdf.code_block('# Line 72: Hashing during registration\npassword_hash = generate_password_hash(password)\n\n# Line 97: Verification during login\ncheck_password_hash(user["password_hash"], password)')

# Section 2
pdf.chapter_title('2. Digital Evidence Security (Symmetric Encryption)')
pdf.chapter_body('File Name: crypto_utils.py\nPurpose: To provide the mathematical lock and key for sensitive evidence files.\nMethod: AES-256 (Fernet Symmetric Encryption)')
pdf.code_block('# From crypto_utils.py\ndef encrypt_data(data: bytes, key: bytes) -> bytes:\n    fernet = Fernet(key)\n    encrypted_data = fernet.encrypt(data)\n    return encrypted_data')

# Section 3
pdf.chapter_title('3. File Integrity & Tamper Checking (SHA-256 Hashing)')
pdf.chapter_body('File Name: app.py\nPurpose: To detect if anyone has secretly changed, modified, or deleted parts of an evidence file.\nMethod: SHA-256 Hashing')
pdf.code_block('# Line 343: Re-calculating hash\ncurrent_hash = crypto_utils.compute_sha256_hash(encrypted_data)\n\n# Line 347: Comparison Logic\nis_valid = current_hash == stored_hash')

# Section 4
pdf.chapter_title('4. UI Connectivity (HTML Form Integration)')
pdf.chapter_body('The security functions are connected to the HTML templates as follows:')
pdf.chapter_body('- User Registration: templates/admin/signup.html\n- Evidence Upload: templates/admin/evidence_upload.html\n- Integrity Check: templates/admin/verification.html\n- Secure Download: templates/operator/view_evidence.html')

pdf.output('Security_Implementation_Report.pdf')
print('PDF generated successfully: Security_Implementation_Report.pdf')
