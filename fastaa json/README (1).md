
# Project fastaa readme

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from datetime import datetime, timedelta
from decimal import Decimal
import secrets
import re

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///banking.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = secrets.token_hex(32)
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)

# Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    phone = db.Column(db.String(15), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    first_name = db.Column(db.String(50), nullable=False)
    last_name = db.Column(db.String(50), nullable=False)
    bvn = db.Column(db.String(11))
    pin_hash = db.Column(db.String(128))
    is_verified = db.Column(db.Boolean, default=False)
    kyc_level = db.Column(db.Integer, default=1)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    accounts = db.relationship('Account', backref='user', lazy=True)

class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    account_number = db.Column(db.String(10), unique=True, nullable=False)
    account_type = db.Column(db.String(20), default='savings')
    balance = db.Column(db.Numeric(15, 2), default=0.00)
    currency = db.Column(db.String(3), default='NGN')
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    transactions = db.relationship('Transaction', backref='account', lazy=True)

class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, db.ForeignKey('account.id'), nullable=False)
    transaction_ref = db.Column(db.String(50), unique=True, nullable=False)
    transaction_type = db.Column(db.String(20), nullable=False)
    amount = db.Column(db.Numeric(15, 2), nullable=False)
    balance_before = db.Column(db.Numeric(15, 2), nullable=False)
    balance_after = db.Column(db.Numeric(15, 2), nullable=False)
    recipient_account = db.Column(db.String(10))
    recipient_name = db.Column(db.String(100))
    description = db.Column(db.String(200))
    status = db.Column(db.String(20), default='pending')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Beneficiary(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    account_number = db.Column(db.String(10), nullable=False)
    account_name = db.Column(db.String(100), nullable=False)
    bank_name = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Card(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    card_number = db.Column(db.String(16), unique=True, nullable=False)
    card_type = db.Column(db.String(20), default='virtual')
    expiry_date = db.Column(db.String(5), nullable=False)
    cvv = db.Column(db.String(3), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    daily_limit = db.Column(db.Numeric(15, 2), default=200000.00)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Bill(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    bill_type = db.Column(db.String(20), nullable=False)
    provider = db.Column(db.String(50), nullable=False)
    amount = db.Column(db.Numeric(15, 2), nullable=False)
    account_number = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(20), default='pending')
    transaction_ref = db.Column(db.String(50), unique=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# Helper Functions
def generate_account_number():
    return '20' + ''.join([str(secrets.randbelow(10)) for _ in range(8)])

def generate_transaction_ref():
    return 'TXN' + datetime.utcnow().strftime('%Y%m%d%H%M%S') + secrets.token_hex(4).upper()

def validate_phone(phone):
    return re.match(r'^\+?234\d{10}$|^0\d{10}$', phone)

def validate_email(email):
    return re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email)

# Authentication Endpoints
@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.json
    
    if not validate_phone(data.get('phone')):
        return jsonify({'error': 'Invalid phone number'}), 400
    
    if not validate_email(data.get('email')):
        return jsonify({'error': 'Invalid email'}), 400
    
    if User.query.filter_by(phone=data['phone']).first():
        return jsonify({'error': 'Phone number already registered'}), 400
    
    if User.query.filter_by(email=data['email']).first():
        return jsonify({'error': 'Email already registered'}), 400
    
    user = User(
        phone=data['phone'],
        email=data['email'],
        password_hash=bcrypt.generate_password_hash(data['password']).decode('utf-8'),
        first_name=data['first_name'],
        last_name=data['last_name']
    )
    
    db.session.add(user)
    db.session.commit()
    
    account = Account(
        user_id=user.id,
        account_number=generate_account_number()
    )
    
    db.session.add(account)
    db.session.commit()
    
    token = create_access_token(identity=user.id)
    
    return jsonify({
        'message': 'Registration successful',
        'token': token,
        'user': {
            'id': user.id,
            'phone': user.phone,
            'email': user.email,
            'name': f"{user.first_name} {user.last_name}",
            'account_number': account.account_number
        }
    }), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.json
    user = User.query.filter_by(phone=data['phone']).first()
    
    if not user or not bcrypt.check_password_hash(user.password_hash, data['password']):
        return jsonify({'error': 'Invalid credentials'}), 401
    
    token = create_access_token(identity=user.id)
    account = Account.query.filter_by(user_id=user.id).first()
    
    return jsonify({
        'token': token,
        'user': {
            'id': user.id,
            'phone': user.phone,
            'email': user.email,
            'name': f"{user.first_name} {user.last_name}",
            'account_number': account.account_number,
            'balance': float(account.balance)
        }
    })

@app.route('/api/auth/set-pin', methods=['POST'])
@jwt_required()
def set_pin():
    user_id = get_jwt_identity()
    data = request.json
    
    if len(data['pin']) != 4 or not data['pin'].isdigit():
        return jsonify({'error': 'PIN must be 4 digits'}), 400
    
    user = User.query.get(user_id)
    user.pin_hash = bcrypt.generate_password_hash(data['pin']).decode('utf-8')
    db.session.commit()
    
    return jsonify({'message': 'PIN set successfully'})

# Account Endpoints
@app.route('/api/account/balance', methods=['GET'])
@jwt_required()
def get_balance():
    user_id = get_jwt_identity()
    account = Account.query.filter_by(user_id=user_id).first()
    
    return jsonify({
        'account_number': account.account_number,
        'balance': float(account.balance),
        'currency': account.currency
    })

@app.route('/api/account/statement', methods=['GET'])
@jwt_required()
def get_statement():
    user_id = get_jwt_identity()
    account = Account.query.filter_by(user_id=user_id).first()
    
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    
    query = Transaction.query.filter_by(account_id=account.id)
    
    if start_date:
        query = query.filter(Transaction.created_at >= datetime.fromisoformat(start_date))
    if end_date:
        query = query.filter(Transaction.created_at <= datetime.fromisoformat(end_date))
    
    transactions = query.order_by(Transaction.created_at.desc()).all()
    
    return jsonify({
        'account_number': account.account_number,
        'transactions': [{
            'ref': t.transaction_ref,
            'type': t.transaction_type,
            'amount': float(t.amount),
            'balance_after': float(t.balance_after),
            'recipient': t.recipient_name,
            'description': t.description,
            'status': t.status,
            'date': t.created_at.isoformat()
        } for t in transactions]
    })

# Transfer Endpoints
@app.route('/api/transfer/intra', methods=['POST'])
@jwt_required()
def intra_transfer():
    user_id = get_jwt_identity()
    data = request.json
    
    user = User.query.get(user_id)
    if not bcrypt.check_password_hash(user.pin_hash, data['pin']):
        return jsonify({'error': 'Invalid PIN'}), 401
    
    sender_account = Account.query.filter_by(user_id=user_id).first()
    recipient_account = Account.query.filter_by(account_number=data['recipient_account']).first()
    
    if not recipient_account:
        return jsonify({'error': 'Recipient account not found'}), 404
    
    amount = Decimal(str(data['amount']))
    
    if sender_account.balance < amount:
        return jsonify({'error': 'Insufficient funds'}), 400
    
    # Debit sender
    sender_balance_before = sender_account.balance
    sender_account.balance -= amount
    
    sender_txn = Transaction(
        account_id=sender_account.id,
        transaction_ref=generate_transaction_ref(),
        transaction_type='debit',
        amount=amount,
        balance_before=sender_balance_before,
        balance_after=sender_account.balance,
        recipient_account=recipient_account.account_number,
        recipient_name=f"{recipient_account.user.first_name} {recipient_account.user.last_name}",
        description=data.get('description', 'Transfer'),
        status='success'
    )
    
    # Credit recipient
    recipient_balance_before = recipient_account.balance
    recipient_account.balance += amount
    
    recipient_txn = Transaction(
        account_id=recipient_account.id,
        transaction_ref=sender_txn.transaction_ref,
        transaction_type='credit',
        amount=amount,
        balance_before=recipient_balance_before,
        balance_after=recipient_account.balance,
        recipient_account=sender_account.account_number,
        recipient_name=f"{user.first_name} {user.last_name}",
        description=data.get('description', 'Transfer'),
        status='success'
    )
    
    db.session.add(sender_txn)
    db.session.add(recipient_txn)
    db.session.commit()
    
    return jsonify({
        'message': 'Transfer successful',
        'transaction_ref': sender_txn.transaction_ref,
        'amount': float(amount),
        'new_balance': float(sender_account.balance)
    })

@app.route('/api/transfer/name-enquiry', methods=['POST'])
@jwt_required()
def name_enquiry():
    data = request.json
    account = Account.query.filter_by(account_number=data['account_number']).first()
    
    if not account:
        return jsonify({'error': 'Account not found'}), 404
    
    return jsonify({
        'account_number': account.account_number,
        'account_name': f"{account.user.first_name} {account.user.last_name}"
    })

# Beneficiary Endpoints
@app.route('/api/beneficiary', methods=['POST'])
@jwt_required()
def add_beneficiary():
    user_id = get_jwt_identity()
    data = request.json
    
    beneficiary = Beneficiary(
        user_id=user_id,
        account_number=data['account_number'],
        account_name=data['account_name'],
        bank_name=data['bank_name']
    )
    
    db.session.add(beneficiary)
    db.session.commit()
    
    return jsonify({'message': 'Beneficiary added successfully'}), 201

@app.route('/api/beneficiary', methods=['GET'])
@jwt_required()
def get_beneficiaries():
    user_id = get_jwt_identity()
    beneficiaries = Beneficiary.query.filter_by(user_id=user_id).all()
    
    return jsonify([{
        'id': b.id,
        'account_number': b.account_number,
        'account_name': b.account_name,
        'bank_name': b.bank_name
    } for b in beneficiaries])

# Bill Payment Endpoints
@app.route('/api/bills/airtime', methods=['POST'])
@jwt_required()
def buy_airtime():
    user_id = get_jwt_identity()
    data = request.json
    
    user = User.query.get(user_id)
    if not bcrypt.check_password_hash(user.pin_hash, data['pin']):
        return jsonify({'error': 'Invalid PIN'}), 401
    
    account = Account.query.filter_by(user_id=user_id).first()
    amount = Decimal(str(data['amount']))
    
    if account.balance < amount:
        return jsonify({'error': 'Insufficient funds'}), 400
    
    balance_before = account.balance
    account.balance -= amount
    
    txn_ref = generate_transaction_ref()
    
    txn = Transaction(
        account_id=account.id,
        transaction_ref=txn_ref,
        transaction_type='debit',
        amount=amount,
        balance_before=balance_before,
        balance_after=account.balance,
        description=f"Airtime - {data['provider']} - {data['phone']}",
        status='success'
    )
    
    bill = Bill(
        user_id=user_id,
        bill_type='airtime',
        provider=data['provider'],
        amount=amount,
        account_number=data['phone'],
        transaction_ref=txn_ref,
        status='success'
    )
    
    db.session.add(txn)
    db.session.add(bill)
    db.session.commit()
    
    return jsonify({
        'message': 'Airtime purchase successful',
        'transaction_ref': txn_ref,
        'amount': float(amount),
        'new_balance': float(account.balance)
    })

@app.route('/api/bills/data', methods=['POST'])
@jwt_required()
def buy_data():
    user_id = get_jwt_identity()
    data = request.json
    
    user = User.query.get(user_id)
    if not bcrypt.check_password_hash(user.pin_hash, data['pin']):
        return jsonify({'error': 'Invalid PIN'}), 401
    
    account = Account.query.filter_by(user_id=user_id).first()
    amount = Decimal(str(data['amount']))
    
    if account.balance < amount:
        return jsonify({'error': 'Insufficient funds'}), 400
    
    balance_before = account.balance
    account.balance -= amount
    
    txn_ref = generate_transaction_ref()
    
    txn = Transaction(
        account_id=account.id,
        transaction_ref=txn_ref,
        transaction_type='debit',
        amount=amount,
        balance_before=balance_before,
        balance_after=account.balance,
        description=f"Data - {data['provider']} - {data['plan']}",
        status='success'
    )
    
    bill = Bill(
        user_id=user_id,
        bill_type='data',
        provider=data['provider'],
        amount=amount,
        account_number=data['phone'],
        transaction_ref=txn_ref,
        status='success'
    )
    
    db.session.add(txn)
    db.session.add(bill)
    db.session.commit()
    
    return jsonify({
        'message': 'Data purchase successful',
        'transaction_ref': txn_ref,
        'amount': float(amount),
        'new_balance': float(account.balance)
    })

# Card Endpoints
@app.route('/api/cards', methods=['POST'])
@jwt_required()
def create_card():
    user_id = get_jwt_identity()
    
    card_number = ''.join([str(secrets.randbelow(10)) for _ in range(16)])
    cvv = ''.join([str(secrets.randbelow(10)) for _ in range(3)])
    expiry = (datetime.utcnow() + timedelta(days=1095)).strftime('%m/%y')
    
    card = Card(
        user_id=user_id,
        card_number=card_number,
        card_type='virtual',
        expiry_date=expiry,
        cvv=cvv
    )
    
    db.session.add(card)
    db.session.commit()
    
    return jsonify({
        'message': 'Virtual card created',
        'card_number': card_number,
        'expiry_date': expiry,
        'cvv': cvv
    }), 201

@app.route('/api/cards', methods=['GET'])
@jwt_required()
def get_cards():
    user_id = get_jwt_identity()
    cards = Card.query.filter_by(user_id=user_id).all()
    
    return jsonify([{
        'id': c.id,
        'card_number': c.card_number[-4:].rjust(16, '*'),
        'card_type': c.card_type,
        'expiry_date': c.expiry_date,
        'is_active': c.is_active,
        'daily_limit': float(c.daily_limit)
    } for c in cards])

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
