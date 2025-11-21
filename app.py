import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from datetime import datetime

app = Flask(__name__)
app.secret_key = 'super_secret_key'  # مفتاح لتشفير الجلسات

# إعدادات الرفع
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'docx'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# إعدادات نظام الدخول
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# كلاس المستخدم (مطلوب لمكتبة flask-login)
class User(UserMixin):
    def __init__(self, id, username, password):
        self.id = id
        self.username = username
        self.password = password

# دالة لجلب المستخدم من قاعدة البيانات عند كل عملية طلب
@login_manager.user_loader
def load_user(user_id):
    conn = sqlite3.connect('files.db')
    curr = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    conn.close()
    if curr:
        return User(curr[0], curr[1], curr[2])
    return None

# دالة تهيئة قاعدة البيانات (محدثة)
def init_db():
    conn = sqlite3.connect('files.db')
    c = conn.cursor()
    # جدول المستخدمين
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                  username TEXT UNIQUE, 
                  password TEXT)''')
    # جدول الملفات (أضفنا user_id لربط الملف بصاحبه)
    c.execute('''CREATE TABLE IF NOT EXISTS files
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                  filename TEXT, 
                  path TEXT, 
                  size INTEGER, 
                  uploaded_at TEXT,
                  user_id INTEGER,
                  FOREIGN KEY(user_id) REFERENCES users(id))''')
    conn.commit()
    conn.close()

init_db()

# --- الروابط (Routes) ---

# 1. صفحة التسجيل (الجديدة مع التنبيهات)
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
        
        try:
            conn = sqlite3.connect('files.db')
            conn.execute('INSERT INTO users (username, password) VALUES (?, ?)', (username, hashed_password))
            conn.commit()
            conn.close()
            # هنا رسالة النجاح
            flash('تم إنشاء الحساب بنجاح! قم بتسجيل الدخول الآن.', 'success') 
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            # هنا رسالة الخطأ
            flash('اسم المستخدم موجود مسبقاً، حاول باسم آخر.', 'danger') 
            return redirect(url_for('register'))
            
    return render_template('register.html')

# 2. صفحة تسجيل الدخول (الجديدة مع التنبيهات)
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = sqlite3.connect('files.db')
        user_data = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()
        
        if user_data and check_password_hash(user_data[2], password):
            user_obj = User(user_data[0], user_data[1], user_data[2])
            login_user(user_obj)
            return redirect(url_for('index'))
        else:
            # هنا رسالة الخطأ
            flash('بيانات الدخول خاطئة، حاول مرة أخرى.', 'danger') 
            return redirect(url_for('login'))
            
    return render_template('login.html')

# 3. تسجيل الخروج
@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

# 4. الصفحة الرئيسية (محمية وتعرض ملفات المستخدم فقط)
@app.route('/')
@login_required
def index():
    conn = sqlite3.connect('files.db')
    conn.row_factory = sqlite3.Row
    # جلب الملفات الخاصة بالمستخدم الحالي فقط
    files = conn.execute('SELECT * FROM files WHERE user_id = ? ORDER BY uploaded_at DESC', (current_user.id,)).fetchall()
    conn.close()
    return render_template('index.html', files=files, name=current_user.username)

# 5. الرفع (مربوط بالمستخدم)
@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    if 'file' not in request.files: return redirect(request.url)
    file = request.files['file']
    if file.filename == '': return redirect(request.url)
    
    if file:
        filename = secure_filename(file.filename)
        # نضع اسم المستخدم في اسم الملف لمنع التداخل
        unique_filename = f"{current_user.id}_{filename}"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
        
        file.save(file_path)
        file_size = os.path.getsize(file_path)
        
        conn = sqlite3.connect('files.db')
        conn.execute('INSERT INTO files (filename, path, size, uploaded_at, user_id) VALUES (?, ?, ?, ?, ?)',
                     (filename, file_path, file_size, datetime.now(), current_user.id))
        conn.commit()
        conn.close()
        
    return redirect(url_for('index'))

# حذف وتحميل الملفات (بقية الكود مشابه لكن يجب التأكد أن المستخدم يملك الملف)
@app.route('/delete/<int:file_id>')
@login_required
def delete_file(file_id):
    conn = sqlite3.connect('files.db')
    # نتأكد أن الملف يخص المستخدم الحالي قبل الحذف
    file_data = conn.execute('SELECT * FROM files WHERE id = ? AND user_id = ?', (file_id, current_user.id)).fetchone()
    
    if file_data:
        # file_data[2] is path
        if os.path.exists(file_data[2]):
            os.remove(file_data[2])
        conn.execute('DELETE FROM files WHERE id = ?', (file_id,))
        conn.commit()
    
    conn.close()
    return redirect(url_for('index'))
# 6. دالة تحميل الملف (الإضافة الناقصة)
@app.route('/download/<filename>')
@login_required
def download_file(filename):
    # نحن حفظنا الملف باسم: رقم المستخدم_اسم الملف
    # لذا عند التحميل يجب أن نبحث عنه بنفس الصيغة
    filename_on_disk = f"{current_user.id}_{filename}"
    
    return send_from_directory(app.config['UPLOAD_FOLDER'], 
                             filename_on_disk, 
                             as_attachment=True, 
                             download_name=filename)

# 7. دالة حذف الحساب (مع التحقق الأمني)
@app.route('/delete_account', methods=['POST'])
@login_required
def delete_account():
    # البيانات القادمة من النافذة المنبثقة
    confirm_username = request.form.get('confirm_username')
    confirm_password = request.form.get('confirm_password')
    
    # 1. التحقق: هل اسم المستخدم المدخل يطابق المستخدم الحالي؟
    if confirm_username != current_user.username:
        flash('خطأ: اسم المستخدم غير مطابق.', 'danger')
        return redirect(url_for('index'))

    # 2. التحقق: هل كلمة المرور صحيحة؟
    if not check_password_hash(current_user.password, confirm_password):
        flash('خطأ: كلمة المرور غير صحيحة. لم يتم حذف الحساب.', 'danger')
        return redirect(url_for('index'))

    # --- إذا وصلنا هنا، فالبيانات صحيحة 100% ---
    
    user_id = current_user.id
    conn = sqlite3.connect('files.db')
    
    # حذف الملفات من القرص الصلب
    user_files = conn.execute('SELECT path FROM files WHERE user_id = ?', (user_id,)).fetchall()
    for file_info in user_files:
        file_path = file_info[0]
        if os.path.exists(file_path):
            os.remove(file_path)
            
    # حذف البيانات من قاعدة البيانات
    conn.execute('DELETE FROM files WHERE user_id = ?', (user_id,))
    conn.execute('DELETE FROM users WHERE id = ?', (user_id,))
    
    conn.commit()
    conn.close()
    
    logout_user()
    flash('تم حذف حسابك وجميع بياناتك نهائياً.', 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)
    