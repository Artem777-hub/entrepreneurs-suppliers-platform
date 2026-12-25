import os
import csv
import io
import psycopg
from psycopg.rows import dict_row
from functools import wraps
from pathlib import Path
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DATABASE_URL = os.environ.get('DATABASE_URL')
UPLOAD_DIR = BASE_DIR / 'instance' / 'payment_documents'
ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'doc', 'docx'}
ROLE_NAMES = {'admin': 'Администратор', 'entrepreneur': 'Предприниматель', 'supplier': 'Поставщик'}
ORDER_STATUSES = ['Новый', 'Подтверждён', 'Отклонён', 'В обработке', 'Отправлен', 'Доставлен', 'Завершён']
PAYMENT_STATUSES = ['На проверке', 'Подтверждён', 'Отклонён']

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'coursework-local-secret-key-change-before-real-use')
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024


def get_db():
    if 'db' not in g:
        if not DATABASE_URL:
            raise RuntimeError(
                'Не задана переменная DATABASE_URL. Укажите строку подключения PostgreSQL '
                'в PowerShell перед запуском приложения.'
            )
        g.db = psycopg.connect(DATABASE_URL, row_factory=dict_row)
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    if not DATABASE_URL:
        raise RuntimeError('Не задана переменная DATABASE_URL для подключения к PostgreSQL.')
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as db:
        schema = (BASE_DIR / 'schema.sql').read_text(encoding='utf-8')
        for statement in schema.split(';'):
            if statement.strip():
                db.execute(statement)

        if db.execute('SELECT COUNT(*) AS amount FROM users').fetchone()['amount'] == 0:
            demo_users = [
                ('admin', generate_password_hash('12345'), 'admin'),
                ('entrepreneur', generate_password_hash('12345'), 'entrepreneur'),
                ('supplier', generate_password_hash('12345'), 'supplier'),
            ]
            for user in demo_users:
                db.execute('INSERT INTO users (username,password_hash,role) VALUES (%s,%s,%s)', user)
            eu = db.execute("SELECT id FROM users WHERE username='entrepreneur'").fetchone()['id']
            su = db.execute("SELECT id FROM users WHERE username='supplier'").fetchone()['id']
            db.execute('INSERT INTO entrepreneurs (user_id,company_name,contact_person,phone,email) VALUES (%s,%s,%s,%s,%s)', (eu,'ИП Демонстрация','Иванов Иван','+7 900 000-00-01','entrepreneur@example.com'))
            db.execute('INSERT INTO suppliers (user_id,company_name,contact_person,phone,email) VALUES (%s,%s,%s,%s,%s)', (su,'ООО Учебный поставщик','Петров Пётр','+7 900 000-00-02','supplier@example.com'))
            categories = [('Электроника','Электронные устройства и аксессуары'),('Товары для дома','Товары для повседневного использования'),('Аксессуары','Дополнительные товары')]
            for category in categories:
                db.execute('INSERT INTO categories (name,description) VALUES (%s,%s)', category)

        if db.execute('SELECT COUNT(*) AS amount FROM products').fetchone()['amount'] == 0:
            cats = {r['name']: r['id'] for r in db.execute('SELECT id,name FROM categories').fetchall()}
            samples = [(cats['Электроника'],'Беспроводные наушники','Наушники с зарядным кейсом'),(cats['Электроника'],'Портативная колонка','Компактная Bluetooth-колонка'),(cats['Товары для дома'],'Настольная лампа','Светодиодная лампа для рабочего стола'),(cats['Аксессуары'],'Рюкзак городской','Повседневный рюкзак')]
            for product in samples:
                db.execute('INSERT INTO products (category_id,name,description) VALUES (%s,%s,%s)', product)

        if db.execute('SELECT COUNT(*) AS amount FROM supplier_offers').fetchone()['amount'] == 0:
            sid = db.execute('SELECT id FROM suppliers ORDER BY id LIMIT 1').fetchone()
            if sid:
                prices = {'Беспроводные наушники':1800,'Портативная колонка':2400,'Настольная лампа':950,'Рюкзак городской':1600}
                for product in db.execute('SELECT id,name FROM products').fetchall():
                    db.execute('INSERT INTO supplier_offers (supplier_id,product_id,purchase_price,stock_quantity,delivery_price) VALUES (%s,%s,%s,%s,%s)', (sid['id'],product['id'],prices.get(product['name'],1000),20,250))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if 'user_id' not in session: return redirect(url_for('login'))
            if session.get('role') not in roles:
                flash('У вас нет доступа к этой странице.', 'error')
                return redirect(url_for('dashboard'))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def entrepreneur_id():
    row = get_db().execute('SELECT id FROM entrepreneurs WHERE user_id=%s',(session['user_id'],)).fetchone()
    return row['id'] if row else None


def supplier_id():
    row = get_db().execute('SELECT id FROM suppliers WHERE user_id=%s',(session['user_id'],)).fetchone()
    return row['id'] if row else None


def owned_order(order_id, role):
    field, owner = ('entrepreneur_id', entrepreneur_id()) if role == 'entrepreneur' else ('supplier_id', supplier_id())
    return get_db().execute(f'SELECT * FROM orders WHERE id=%s AND {field}=%s',(order_id,owner)).fetchone()


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.',1)[1].lower() in ALLOWED_EXTENSIONS


@app.route('/')
def index(): return redirect(url_for('dashboard' if 'user_id' in session else 'login'))


@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username=request.form.get('username','').strip(); password=request.form.get('password','')
        user=get_db().execute('SELECT * FROM users WHERE username=%s AND is_active=1',(username,)).fetchone()
        if user and check_password_hash(user['password_hash'],password):
            session.clear(); session.update(user_id=user['id'],username=user['username'],role=user['role'])
            return redirect(url_for('dashboard'))
        flash('Неверный логин или пароль.','error')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout(): session.clear(); return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    db=get_db(); role=session['role']
    stats={'products':db.execute('SELECT COUNT(*) AS amount FROM products WHERE is_active=1').fetchone()['amount'], 'offers':db.execute('SELECT COUNT(*) AS amount FROM supplier_offers WHERE is_active=1').fetchone()['amount'], 'orders':db.execute('SELECT COUNT(*) AS amount FROM orders').fetchone()['amount']}
    if role=='supplier':
        stats['offers']=db.execute('SELECT COUNT(*) AS amount FROM supplier_offers WHERE supplier_id=%s AND is_active=1',(supplier_id(),)).fetchone()['amount']
        stats['orders']=db.execute('SELECT COUNT(*) AS amount FROM orders WHERE supplier_id=%s',(supplier_id(),)).fetchone()['amount']
    elif role=='entrepreneur':
        stats['orders']=db.execute('SELECT COUNT(*) AS amount FROM orders WHERE entrepreneur_id=%s',(entrepreneur_id(),)).fetchone()['amount']
    else: stats['users']=db.execute('SELECT COUNT(*) AS amount FROM users').fetchone()['amount']
    return render_template('dashboard.html',role_name=ROLE_NAMES[role],stats=stats)


@app.route('/catalog')
@role_required('entrepreneur','admin')
def catalog():
    q=request.args.get('q','').strip()
    sql='''SELECT so.id offer_id,p.name,p.description,c.name category,so.purchase_price,so.delivery_price,so.stock_quantity,s.company_name supplier
           FROM supplier_offers so JOIN products p ON p.id=so.product_id LEFT JOIN categories c ON c.id=p.category_id JOIN suppliers s ON s.id=so.supplier_id
           WHERE so.is_active=1 AND p.is_active=1 AND so.stock_quantity>0'''
    args=[]
    if q: sql+=' AND (p.name ILIKE %s OR c.name ILIKE %s OR s.company_name ILIKE %s)'; args=[f'%{q}%']*3
    offers=get_db().execute(sql+' ORDER BY p.name',args).fetchall()
    return render_template('catalog.html',offers=offers,search=q)


@app.route('/supplier/offers')
@role_required('supplier')
def supplier_offers():
    offers=get_db().execute('SELECT so.id,p.name,so.purchase_price,so.delivery_price,so.stock_quantity,so.is_active FROM supplier_offers so JOIN products p ON p.id=so.product_id WHERE so.supplier_id=%s ORDER BY p.name',(supplier_id(),)).fetchall()
    return render_template('supplier_offers.html',offers=offers)


@app.route('/supplier/offers/add',methods=['GET','POST'])
@role_required('supplier')
def add_offer():
    db=get_db(); products=db.execute('SELECT id,name FROM products WHERE is_active=1 ORDER BY name').fetchall()
    if request.method=='POST':
        try:
            pid=int(request.form['product_id']); price=float(request.form['purchase_price']); delivery=float(request.form.get('delivery_price') or 0); stock=int(request.form['stock_quantity'])
            if min(price,delivery,stock)<0 or not db.execute('SELECT id FROM products WHERE id=%s',(pid,)).fetchone(): raise ValueError
            db.execute('INSERT INTO supplier_offers (supplier_id,product_id,purchase_price,delivery_price,stock_quantity) VALUES (%s,%s,%s,%s,%s)',(supplier_id(),pid,price,delivery,stock)); db.commit()
            flash('Предложение добавлено.','success'); return redirect(url_for('supplier_offers'))
        except (ValueError,KeyError): flash('Проверьте введённые значения.','error')
    return render_template('offer_form.html',products=products)


@app.route('/supplier/offers/<int:offer_id>/edit',methods=['GET','POST'])
@role_required('supplier')
def edit_offer(offer_id):
    db=get_db(); offer=db.execute('SELECT so.*,p.name product_name FROM supplier_offers so JOIN products p ON p.id=so.product_id WHERE so.id=%s AND so.supplier_id=%s',(offer_id,supplier_id())).fetchone()
    if not offer: abort(404)
    if request.method=='POST':
        try:
            price=float(request.form['purchase_price']); delivery=float(request.form.get('delivery_price') or 0); stock=int(request.form['stock_quantity'])
            if min(price,delivery,stock)<0: raise ValueError
            db.execute('UPDATE supplier_offers SET purchase_price=%s,delivery_price=%s,stock_quantity=%s,updated_at=CURRENT_TIMESTAMP::text WHERE id=%s',(price,delivery,stock,offer_id)); db.commit(); flash('Предложение обновлено.','success'); return redirect(url_for('supplier_offers'))
        except (ValueError,KeyError): flash('Введите корректные неотрицательные значения.','error')
    return render_template('offer_edit.html',offer=offer)


@app.route('/supplier/offers/<int:offer_id>/toggle',methods=['POST'])
@role_required('supplier')
def toggle_offer(offer_id):
    db=get_db(); row=db.execute('SELECT is_active FROM supplier_offers WHERE id=%s AND supplier_id=%s',(offer_id,supplier_id())).fetchone()
    if row: db.execute('UPDATE supplier_offers SET is_active=%s WHERE id=%s',(0 if row['is_active'] else 1,offer_id)); db.commit(); flash('Статус предложения изменён.','success')
    return redirect(url_for('supplier_offers'))


@app.route('/orders/create/<int:offer_id>',methods=['GET','POST'])
@role_required('entrepreneur')
def create_order(offer_id):
    db=get_db(); offer=db.execute('''SELECT so.*,p.name product_name,s.company_name supplier_name FROM supplier_offers so JOIN products p ON p.id=so.product_id JOIN suppliers s ON s.id=so.supplier_id WHERE so.id=%s AND so.is_active=1 AND p.is_active=1''',(offer_id,)).fetchone()
    if not offer or offer['stock_quantity']<1: flash('Предложение недоступно.','error'); return redirect(url_for('catalog'))
    if request.method=='POST':
        try:
            qty=int(request.form['quantity']); name=request.form['full_name'].strip(); phone=request.form['phone'].strip(); address=request.form['address'].strip()
            if qty<1 or qty>offer['stock_quantity'] or not name or not phone or not address: raise ValueError
            cur=db.execute('INSERT INTO recipients (full_name,phone,address) VALUES (%s,%s,%s) RETURNING id',(name,phone,address)); recipient=cur.fetchone()['id']
            total=qty*offer['purchase_price']+offer['delivery_price']
            cur=db.execute("INSERT INTO orders (entrepreneur_id,supplier_id,recipient_id,status,total_amount) VALUES (%s,%s,%s,'Новый',%s) RETURNING id",(entrepreneur_id(),offer['supplier_id'],recipient,total)); oid=cur.fetchone()['id']
            db.execute('INSERT INTO order_items (order_id,offer_id,quantity,unit_price) VALUES (%s,%s,%s,%s)',(oid,offer_id,qty,offer['purchase_price']))
            db.execute('UPDATE supplier_offers SET stock_quantity=stock_quantity-%s WHERE id=%s',(qty,offer_id))
            db.execute("INSERT INTO deliveries (order_id,delivery_status) VALUES (%s,'Не отправлен')",(oid,))
            db.execute('INSERT INTO financial_operations (order_id,operation_type,amount,note) VALUES (%s,%s,%s,%s)',(oid,'Закупка',qty*offer['purchase_price'],'Расчётная стоимость товаров'))
            db.commit(); flash(f'Заказ №{oid} создан и передан поставщику.','success'); return redirect(url_for('my_orders'))
        except (ValueError,KeyError): db.rollback(); flash('Проверьте количество и данные получателя.','error')
    return render_template('order_form.html',offer=offer)


@app.route('/my-orders')
@role_required('entrepreneur')
def my_orders():
    orders=get_db().execute('''SELECT o.*,s.company_name supplier_name,r.full_name recipient_name,d.delivery_status,d.tracking_number,
      (SELECT verification_status FROM payment_documents pd WHERE pd.order_id=o.id ORDER BY pd.id DESC LIMIT 1) payment_status
      FROM orders o JOIN suppliers s ON s.id=o.supplier_id JOIN recipients r ON r.id=o.recipient_id LEFT JOIN deliveries d ON d.order_id=o.id
      WHERE o.entrepreneur_id=%s ORDER BY o.created_at DESC,o.id DESC''',(entrepreneur_id(),)).fetchall()
    return render_template('my_orders.html',orders=orders)


@app.route('/orders/<int:order_id>')
@login_required
def order_detail(order_id):
    role=session['role']; db=get_db()
    if role=='entrepreneur': order=owned_order(order_id,'entrepreneur')
    elif role=='supplier': order=owned_order(order_id,'supplier')
    else: order=db.execute('SELECT * FROM orders WHERE id=%s',(order_id,)).fetchone()
    if not order: abort(404)
    details=db.execute('''SELECT oi.quantity,oi.unit_price,p.name FROM order_items oi JOIN supplier_offers so ON so.id=oi.offer_id JOIN products p ON p.id=so.product_id WHERE oi.order_id=%s''',(order_id,)).fetchall()
    recipient=db.execute('SELECT * FROM recipients WHERE id=%s',(order['recipient_id'],)).fetchone()
    delivery=db.execute('SELECT * FROM deliveries WHERE order_id=%s',(order_id,)).fetchone()
    payments=db.execute('SELECT * FROM payment_documents WHERE order_id=%s ORDER BY id DESC',(order_id,)).fetchall()
    return render_template('order_detail.html',order=order,items=details,recipient=recipient,delivery=delivery,payments=payments,role=role,order_statuses=ORDER_STATUSES)


@app.route('/orders/<int:order_id>/status',methods=['POST'])
@role_required('supplier')
def update_order_status(order_id):
    db=get_db(); order=owned_order(order_id,'supplier'); status=request.form.get('status')
    if not order: abort(404)
    if status not in ORDER_STATUSES: abort(400)
    db.execute('UPDATE orders SET status=%s,updated_at=CURRENT_TIMESTAMP::text WHERE id=%s',(status,order_id)); db.commit(); flash('Статус заказа обновлён.','success'); return redirect(url_for('order_detail',order_id=order_id))


@app.route('/supplier/orders')
@role_required('supplier')
def supplier_orders():
    orders=get_db().execute('''SELECT o.*,r.full_name recipient_name,d.delivery_status FROM orders o JOIN recipients r ON r.id=o.recipient_id LEFT JOIN deliveries d ON d.order_id=o.id WHERE o.supplier_id=%s ORDER BY o.created_at DESC''',(supplier_id(),)).fetchall()
    return render_template('supplier_orders.html',orders=orders)


@app.route('/orders/<int:order_id>/payment',methods=['POST'])
@role_required('entrepreneur')
def upload_payment(order_id):
    order=owned_order(order_id,'entrepreneur')
    if not order: abort(404)
    file=request.files.get('document'); note=request.form.get('document_note','').strip()
    if not note and (not file or not file.filename): flash('Укажите комментарий или приложите файл.','error'); return redirect(url_for('order_detail',order_id=order_id))
    filename=''
    if file and file.filename:
        if not allowed_file(file.filename): flash('Допустимые форматы: PDF, PNG, JPG, DOC, DOCX.','error'); return redirect(url_for('order_detail',order_id=order_id))
        safe=secure_filename(file.filename); filename=f'{order_id}_{datetime.now().strftime("%Y%m%d%H%M%S%f")}_{safe}'; file.save(UPLOAD_DIR/filename)
    get_db().execute("INSERT INTO payment_documents (order_id,document_name,document_note,verification_status) VALUES (%s,%s,%s,'На проверке')",(order_id,filename or 'Без файла',note)); get_db().commit()
    flash('Документ об оплате отправлен на проверку.','success'); return redirect(url_for('order_detail',order_id=order_id))


@app.route('/admin/payments')
@role_required('admin')
def admin_payments():
    rows=get_db().execute('''SELECT pd.*,o.id order_number,u.username entrepreneur_login FROM payment_documents pd JOIN orders o ON o.id=pd.order_id JOIN entrepreneurs e ON e.id=o.entrepreneur_id JOIN users u ON u.id=e.user_id ORDER BY pd.uploaded_at DESC''').fetchall()
    return render_template('admin_payments.html',payments=rows)


@app.route('/admin/payments/<int:payment_id>/check',methods=['POST'])
@role_required('admin')
def check_payment(payment_id):
    status=request.form.get('status')
    if status not in PAYMENT_STATUSES: abort(400)
    db=get_db(); row=db.execute('SELECT * FROM payment_documents WHERE id=%s',(payment_id,)).fetchone()
    if not row: abort(404)
    db.execute('UPDATE payment_documents SET verification_status=%s,checked_at=CURRENT_TIMESTAMP::text WHERE id=%s',(status,payment_id)); db.commit(); flash('Результат проверки сохранён.','success'); return redirect(url_for('admin_payments'))


@app.route('/admin/payments/file/<int:payment_id>')
@role_required('admin')
def payment_file(payment_id):
    row=get_db().execute('SELECT document_name FROM payment_documents WHERE id=%s',(payment_id,)).fetchone()
    if not row or row['document_name']=='Без файла': abort(404)
    path=UPLOAD_DIR/row['document_name']
    if not path.is_file(): abort(404)
    return send_file(path,as_attachment=True)


@app.route('/orders/<int:order_id>/delivery',methods=['POST'])
@role_required('supplier')
def update_delivery(order_id):
    if not owned_order(order_id,'supplier'): abort(404)
    carrier=request.form.get('carrier','').strip(); tracking=request.form.get('tracking_number','').strip(); status=request.form.get('delivery_status','Не отправлен')
    if status not in ['Не отправлен','Подготовлен','Отправлен','Доставлен']: abort(400)
    shipped=datetime.now().strftime('%Y-%m-%d %H:%M:%S') if status in ['Отправлен','Доставлен'] else None
    db=get_db(); db.execute("UPDATE deliveries SET carrier=%s,tracking_number=%s,delivery_status=%s,shipped_at=COALESCE(%s,shipped_at),delivered_at=CASE WHEN %s='Доставлен' THEN CURRENT_TIMESTAMP::text ELSE delivered_at END WHERE order_id=%s",(carrier,tracking,status,shipped,status,order_id))
    if status=='Отправлен': db.execute("UPDATE orders SET status='Отправлен',updated_at=CURRENT_TIMESTAMP::text WHERE id=%s",(order_id,))
    elif status=='Доставлен': db.execute("UPDATE orders SET status='Доставлен',updated_at=CURRENT_TIMESTAMP::text WHERE id=%s",(order_id,))
    db.commit(); flash('Сведения об отправке сохранены.','success'); return redirect(url_for('order_detail',order_id=order_id))


@app.route('/admin/users')
@role_required('admin')
def admin_users():
    users=get_db().execute('SELECT id,username,role,is_active,created_at FROM users ORDER BY id').fetchall()
    return render_template('admin_users.html',users=users,role_names=ROLE_NAMES)


@app.route('/reports')
@role_required('admin')
def reports():
    db = get_db()

    offers = db.execute('''
        SELECT
            p.name product,
            s.company_name supplier,
            so.purchase_price,
            so.delivery_price,
            so.stock_quantity,
            so.is_active
        FROM supplier_offers so
        JOIN products p ON p.id = so.product_id
        JOIN suppliers s ON s.id = so.supplier_id
        ORDER BY p.name
    ''').fetchall()

    statuses = db.execute('''
        SELECT
            status,
            COUNT(*) count,
            COALESCE(SUM(total_amount), 0) total
        FROM orders
        GROUP BY status
        ORDER BY status
    ''').fetchall()

    finances = db.execute('''
        SELECT
            s.company_name supplier,
            (SELECT COUNT(*)
             FROM orders o
             WHERE o.supplier_id = s.id) order_count,

            COALESCE((
                SELECT SUM(o.total_amount)
                FROM orders o
                WHERE o.supplier_id = s.id
            ), 0) total_amount,

            COALESCE((
                SELECT SUM(oi.quantity * oi.unit_price)
                FROM order_items oi
                JOIN orders o2 ON o2.id = oi.order_id
                WHERE o2.supplier_id = s.id
            ), 0) goods_amount

        FROM suppliers s
        ORDER BY s.company_name
    ''').fetchall()

    categories = db.execute('''
        SELECT id, name, description
        FROM categories
        ORDER BY name
    ''').fetchall()

    return render_template(
        'reports.html',
        offers=offers,
        statuses=statuses,
        finances=finances,
        categories=categories
    )


@app.route('/reports/export/<kind>')
@role_required('admin')
def export_report(kind):
    db = get_db()

    queries = {
        'offers': (
            'Перечень товарных предложений',
            ['Товар', 'Поставщик', 'Закупочная цена',
             'Доставка', 'Остаток', 'Активно'],
            '''
            SELECT
                p.name,
                s.company_name,
                so.purchase_price,
                so.delivery_price,
                so.stock_quantity,
                CASE so.is_active WHEN 1 THEN 'Да' ELSE 'Нет' END
            FROM supplier_offers so
            JOIN products p ON p.id = so.product_id
            JOIN suppliers s ON s.id = so.supplier_id
            ORDER BY p.name
            '''
        ),

        'orders': (
            'Сводка заказов по статусам',
            ['Статус', 'Количество заказов', 'Сумма заказов'],
            '''
            SELECT
                status,
                COUNT(*),
                ROUND(SUM(total_amount)::numeric, 2)
            FROM orders
            GROUP BY status
            ORDER BY status
            '''
        ),

        'finance': (
            'Финансовая сводка по поставщикам',
            [
                'Поставщик',
                'Количество заказов',
                'Общая сумма заказов (товары и доставка)',
                'Сумма закупки товаров'
            ],
            '''
            SELECT
                s.company_name AS supplier,
        
                (SELECT COUNT(*)
                 FROM orders o
                 WHERE o.supplier_id = s.id) AS order_count,
        
                (SELECT COALESCE(SUM(o.total_amount), 0)
                 FROM orders o
                 WHERE o.supplier_id = s.id) AS total_amount,
        
                (SELECT COALESCE(SUM(oi.quantity * oi.unit_price), 0)
                 FROM order_items oi
                 JOIN orders o2 ON o2.id = oi.order_id
                 WHERE o2.supplier_id = s.id) AS goods_amount
        
            FROM suppliers s
            ORDER BY s.company_name
            '''
        ),

        'categories': (
            'Список категорий товаров',
            ['ID', 'Название', 'Описание'],
            '''
            SELECT id, name, description
            FROM categories
            ORDER BY name
            '''
        )
    }

    if kind not in queries:
        abort(404)

    title, headers, sql = queries[kind]
    rows = db.execute(sql).fetchall()
    fmt = request.args.get('format', 'xlsx')

    if fmt == 'csv':
        output = io.StringIO(newline='')
        writer = csv.writer(output, delimiter=';')
        writer.writerow(headers)
        writer.writerows([tuple(r.values()) for r in rows])

        data = io.BytesIO(
            ('\ufeff' + output.getvalue()).encode('utf-8')
        )

        return send_file(
            data,
            mimetype='text/csv; charset=utf-8',
            as_attachment=True,
            download_name=f'{kind}_report.csv'
        )

    from openpyxl.utils import get_column_letter
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment

    wb = Workbook()
    ws = wb.active
    ws.title = 'Отчёт'

    ws.append([title])
    ws.merge_cells(
        start_row=1,
        start_column=1,
        end_row=1,
        end_column=len(headers)
    )

    ws['A1'].font = Font(bold=True, size=14)
    ws.append(headers)

    for cell in ws[2]:
        cell.font = Font(bold=True, color='FFFFFF')
        cell.fill = PatternFill('solid', fgColor='315B78')
        cell.alignment = Alignment(wrap_text=True)

    for row in rows:
        ws.append(list(row.values()))

    ws.freeze_panes = 'A3'
    ws.auto_filter.ref = ws.dimensions

    for col in ws.columns:
        letter = get_column_letter(col[0].column)
        ws.column_dimensions[letter].width = min(
            max(max(len(str(c.value or '')) for c in col) + 2, 14),
            38
        )

    stream = io.BytesIO()
    wb.save(stream)
    stream.seek(0)

    return send_file(
        stream,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        as_attachment=True,
        download_name=f'{kind}_report.xlsx'
    )

@app.errorhandler(413)
def too_large(error): return 'Файл слишком большой. Максимальный размер — 8 МБ.',413


if __name__=='__main__':
    init_db()
    app.run(debug=True)
