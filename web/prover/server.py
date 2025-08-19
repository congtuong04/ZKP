from flask import Flask, request, render_template_string, redirect, send_from_directory, session
from flask import jsonify
from flask import Flask, jsonify, abort
from flask import send_file
import subprocess
import os
import sys
import json


def extract_role_from_email(email):
    # Assume email format: user@role.company.com
    try:
        return email.split("@")[1].split(".")[0]
    except Exception:
        return None

def find_role_by_root(target_root):
    #Find role corresponding to root by checking all files in roots
    roles = ["finance", "hr", "it", "sales"]  # List of available roles
    
    for role in roles:
        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        try:
            if os.path.exists(roots_path):
                with open(roots_path, 'r', encoding='utf-8') as f:
                    root_data = json.load(f)
                    stored_root = str(root_data.get('root', ''))
                    
                    if stored_root == str(target_root):
                        return role
            else:
                print(f"[DEBUG] File does not exist: {roots_path}")
        except Exception as e:
            print(f"Error reading {roots_path}: {e}")
            continue
    
    return None  # No role found

# Ensure terminal displays UTF-8 correctly
sys.stdout.reconfigure(encoding='utf-8')

app = Flask(__name__)
app.secret_key = 'zk_rbac_2025_super_secure_key_f8a9b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2'


def poseidon_hash(inputs):
    #Call Node.js script to hash Poseidon with 2 inputs.
    if len(inputs) != 2:
        raise ValueError("Poseidon hash requires exactly 2 inputs.")
    js_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../merkle/poseidon_hash.js"))
    result = subprocess.run(
        ["node", js_path, str(inputs[0]), str(inputs[1])],
        capture_output=True,
        text=True,
        check=True
    )
    return int(result.stdout.strip())

# Load HTML template
html_path = os.path.join(os.path.dirname(__file__), "index.html")
with open(html_path, "r", encoding="utf-8") as f:
    html_template = f.read()

# function to generate Merkle root
def build_merkle_root(leaves):
    # Convert leaves to int if needed
    nodes = [int(x) for x in leaves]
    while len(nodes) > 1:
        next_level = []
        for i in range(0, len(nodes), 2):
            left = nodes[i]
            right = nodes[i+1] if i+1 < len(nodes) else left
            # Call poseidon_hash with 2 inputs (same as backend you're using)
            h = poseidon_hash([left, right])
            next_level.append(h)
        nodes = next_level
    return str(nodes[0])

# Function to verify proof from client
def verify_proof_from_client(proof, public_signals):
    # Path to zkey and verification key
    vkey_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs/verification_key.json"))

    # Path to outputs directory to save temporary files
    outputs_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs"))
    proof_path = os.path.join(outputs_dir, "proof.json")
    public_path = os.path.join(outputs_dir, "public.json")

    # Save proof and public signals temporarily to outputs directory
    with open(proof_path, "w", encoding="utf-8") as f:
        json.dump(proof, f)
    with open(public_path, "w", encoding="utf-8") as f:
        json.dump(public_signals, f)

    # Call snarkjs to verify
    try:
        result = subprocess.run([
            "snarkjs.cmd", "groth16", "verify",
            vkey_path, public_path, proof_path
        ], capture_output=True, text=True, check=True)
        
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        return False, e.stderr

# Main route to handle login
@app.route("/", methods=["GET", "POST"])
def zk_process():
    return render_template_string(html_template)

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


# Handle when user sends proof and public signals
@app.route('/verify_login', methods=['POST'])
def verify_login_route():
    print("Verifying login...")
    data = request.get_json(silent=True) or {}

    # Lấy proof & public signals từ client
    proof = data.get('proof')
    public_signals = data.get('publicSignals')

    if proof is None or public_signals is None:
        return jsonify({
            "success": False,
            "message": "Missing proof or publicSignals!"
        }), 400

    # Verify proof bằng snarkjs
    ok, msg = verify_proof_from_client(proof, public_signals)
    if not ok:
        return jsonify({
            "success": False,
            "message": "Proof is invalid!",
            "log": msg
        }), 200

    # publicSignals[1] = root (theo mạch hiện tại của bạn)
    if len(public_signals) < 2:
        return jsonify({
            "success": False,
            "message": "Public signals incomplete!",
            "log": msg
        }), 200

    verified_root = str(public_signals[1]).strip()
    print(f"[DEBUG] verified_root: {verified_root}")

    # Suy ra role từ root (roots/{role}.json)
    role = find_role_by_root(verified_root)
    if not role:
        return jsonify({
            "success": False,
            "message": "Root does not exist in the system!",
            "verified_root": verified_root
        }), 200

    # ---- Map position bằng email client gửi kèm (giữ nguyên flow frontend) ----
    email_plain = (data.get('email') or '').strip().lower()
    print(f"[DEBUG] email_plain from client: {email_plain}")

    position = "employee"  # default
    employees_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), f"../../employees/employees_{role}.json")
    )

    try:
        if os.path.exists(employees_path) and email_plain:
            with open(employees_path, 'r', encoding='utf-8') as f:
                employees = json.load(f)

            # Tìm đúng record theo email (case-insensitive)
            matched = next(
                (emp for emp in employees
                 if (emp.get('email', '').strip().lower() == email_plain)),
                None
            )

            if matched:
                position = matched.get('position', 'employee')
                print(f"[DEBUG] Matched employee: email={matched.get('email')} position={position}")
            else:
                print("[DEBUG] Email not found in employees file. Keep default 'employee'.")
        else:
            print("[DEBUG] employees file missing OR client did not send email.")
    except Exception as e:
        print(f"[DEBUG] Error deriving position by email: {e}")

    # ---- Lưu session & trả URL chuyển hướng ----
    session.clear()  # tránh dính session cũ
    session['user_role'] = role
    session['position'] = position

    return jsonify({
        "success": True,
        "message": "Login successful!",
        "role": role,
        "position": position,
        "redirect_url": f"/home/{role}-{position}-dashboard.html"
    }), 200


# Separate endpoint for verifying old password during password change
def read_payload(req):
    """
    Trả về payload từ JSON, form, hoặc raw body.
    """
    try:
        # 1. Ưu tiên JSON
        data = req.get_json(silent=True, force=True)
        if isinstance(data, dict):
            return data
    except Exception:
        pass

    # 2. Nếu là form (x-www-form-urlencoded, multipart)
    if req.form:
        return req.form.to_dict(flat=True)

    # 3. Nếu vẫn chưa có → thử parse raw body
    try:
        raw = req.data.decode("utf-8").strip()
        if raw:
            return json.loads(raw)
    except Exception:
        pass

    return {}

# 1) Xác thực mật khẩu cũ bằng proof, trả role + root, và lưu root vào session
@app.route('/verify_old_password', methods=['POST'])
def verify_old_password_route():
    try:
        data = read_payload(request)
        proof = data.get('proof')
        public_signals = data.get('publicSignals')

        if not proof or not public_signals or not isinstance(public_signals, (list, tuple)) or len(public_signals) < 2:
            return jsonify(success=False, message="Missing/invalid proof/publicSignals"), 400

        ok, logmsg = verify_proof_from_client(proof, public_signals)
        if not ok:
            return jsonify(success=False, message="Proof is invalid", log=logmsg), 400

        verified_root = str(public_signals[1]).strip()
        role = find_role_by_root(verified_root)
        if not role:
            return jsonify(success=False, message="Root not found/tampered", verified_root=verified_root), 404

        session['verified_root'] = verified_root
        return jsonify(success=True, message="Old password verification OK", role=role, root=verified_root)
    except Exception as e:
        return jsonify(success=False, message=f"Server error: {e}"), 500

# 2) (Giữ để tương thích cũ – KHÔNG dùng nữa nếu theo luồng mới)
@app.route('/update_employee_secret', methods=['POST'])
def update_employee_secret():
    try:
        data = read_payload(request)
        email = (data.get('email') or '').strip().lower()
        role = data.get('role')
        new_secret = data.get('new_secret')

        if not (email and role and new_secret):
            return jsonify(success=False, message="Missing email/role/new_secret"), 400

        employees_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../employees/employees_{role}.json"))
        if not os.path.exists(employees_path):
            return jsonify(success=False, message=f"Employees file not found for role '{role}'"), 404

        with open(employees_path, 'r', encoding='utf-8') as f:
            employees = json.load(f)

        found = False
        for emp in employees:
            emp.setdefault('position', 'employee')
            if (emp.get('email','').strip().lower() == email):
                emp['secret'] = new_secret
                found = True
                break

        if not found:
            return jsonify(success=False, message="Employee not found"), 404

        with open(employees_path, 'w', encoding='utf-8') as f:
            json.dump(employees, f, ensure_ascii=False, indent=2)

        return jsonify(success=True)
    except Exception as e:
        return jsonify(success=False, message=f"Server error: {e}"), 500

# 3) Đổi mật khẩu – cập nhật CẢ roots và employees (1 API duy nhất)
@app.route('/change_password', methods=['POST'])
def change_password():
    try:
        print("[/change_password] content_type =", request.content_type)
        print("[/change_password] raw body =", request.get_data(as_text=True))

        data = read_payload(request)
        print("[/change_password] parsed data =", data)

        new_leaf   = str(data.get('new_leaf') or '').strip()
        index_raw  = data.get('index')
        role       = data.get('role')
        email      = (data.get('email') or '').strip().lower()
        new_secret = data.get('new_secret')

        if not new_leaf:
            return jsonify(success=False, message="Missing new_leaf"), 400
        if index_raw is None:
            return jsonify(success=False, message="Missing index"), 400
        try:
            index = int(index_raw)
        except:
            return jsonify(success=False, message="Index must be integer"), 400
        if not (email and new_secret):
            return jsonify(success=False, message="Missing email/new_secret"), 400

        # ƯU TIÊN root đã verify
        verified_root = session.get('verified_root') or (data.get('verified_root') or '').strip()
        if verified_root:
            role_from_root = find_role_by_root(verified_root)
            if not role_from_root:
                return jsonify(success=False, message="Root not found/tampered"), 403
            role = role_from_root
        if not role:
            return jsonify(success=False, message="Missing role or verified_root"), 400

        # ---- update roots ----
        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        if not os.path.exists(roots_path):
            return jsonify(success=False, message=f"Roots file not found for role '{role}'"), 404

        with open(roots_path, 'r', encoding='utf-8') as f:
            roots = json.load(f)

        leaves = roots.get('leaves', [])
        if not (0 <= index < len(leaves)):
            return jsonify(success=False, message="Invalid index"), 400

        leaves[index] = new_leaf
        roots['leaves'] = leaves
        roots['root']   = build_merkle_root(leaves)

        with open(roots_path, 'w', encoding='utf-8') as f:
            json.dump(roots, f, ensure_ascii=False, indent=2)

        # ---- update employees ----
        employees_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../employees/employees_{role}.json"))
        if os.path.exists(employees_path):
            with open(employees_path, 'r', encoding='utf-8') as f:
                employees = json.load(f)
            for emp in employees:
                emp.setdefault('position', 'employee')
                if emp.get('email','').strip().lower() == email:
                    emp['secret'] = new_secret
                    break
            with open(employees_path, 'w', encoding='utf-8') as f:
                json.dump(employees, f, ensure_ascii=False, indent=2)

        session.clear()
        return jsonify(success=True, message="Password changed successfully!")

    except Exception as e:
        import traceback
        print(traceback.format_exc())
        return jsonify(success=False, message=f"Server error: {e}"), 500

#=====================================  Register new account =========================================
# Check email exists   
@app.route('/check_email', methods=['POST'])
def check_email():
    data = request.get_json()
    email_hash = str(data['email_hash'])
    role = data['role']
    roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
    if not os.path.exists(roots_path):
        return jsonify({"success": False, "message": "Role does not exist!"})

    with open(roots_path, 'r', encoding='utf-8') as f:
        roots = json.load(f)
    emails = roots.get('emails', [])
    # Check duplicate email
    if email_hash in emails:
        return jsonify({"success": False, "message": "Email already exists!"})
    return jsonify({"success": True, "message": "Email does not exist, can register."})

# Register new account
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    email_hash = str(data['email_hash'])
    leaf_hash = str(data['leaf_hash'])
    role = data['role']
    roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
    if not os.path.exists(roots_path):
        return jsonify({"success": False, "message": "Role does not exist!"})
    with open(roots_path, 'r', encoding='utf-8') as f:
        roots = json.load(f)
    leaves = roots.get('leaves', [])
    emails = roots.get('emails', [])
    try:
        idx = leaves.index("0")
    except ValueError:
        return jsonify({"success": False, "message": "No registration slots available!"})
    leaves[idx] = leaf_hash
    if len(emails) < len(leaves):
        emails.append(email_hash)
    else:
        emails[idx] = email_hash
    roots['leaves'] = leaves
    roots['emails'] = emails
    roots['root'] = build_merkle_root(leaves)
    with open(roots_path, 'w', encoding='utf-8') as f:
        json.dump(roots, f, ensure_ascii=False, indent=2)
    return jsonify({"success": True, "message": "Registration successful!"})

# Add email and secret to file in employees folder (Trial step)
@app.route('/add_employee', methods=['POST'])
def add_employee():
    data = request.get_json()
    email = (data.get('email') or '').strip().lower()
    secret = data.get('secret')
    role = data.get('role')
    position = data.get('position', 'employee')  # <- nhận position

    employees_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../employees/employees_{role}.json"))
    try:
        if os.path.exists(employees_path):
            with open(employees_path, 'r', encoding='utf-8') as f:
                employees = json.load(f)
        else:
            employees = []
        employees.append({"email": email, "secret": secret, "position": position})  # <- lưu position
        with open(employees_path, 'w', encoding='utf-8') as f:
            json.dump(employees, f, ensure_ascii=False, indent=2)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)})

def require_admin():
    return ('user_role' in session) and (session.get('position') == 'admin')

@app.route('/list_users', methods=['POST'])
def list_users():
    if not require_admin():
        return jsonify({"success": False, "message": "Unauthorized"}), 403

    data = request.get_json() or {}
    role = data.get('role')

    roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
    employees_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../employees/employees_{role}.json"))

    if not os.path.exists(roots_path):
        return jsonify({"success": False, "message": f"Role {role} does not exist!"})

    with open(roots_path, 'r', encoding='utf-8') as f:
        roots = json.load(f)
    leaves = roots.get('leaves', [])

    employees = []
    if os.path.exists(employees_path):
        with open(employees_path, 'r', encoding='utf-8') as f:
            employees = json.load(f)

    users = []
    for i, leaf in enumerate(leaves):
        users.append({
            "index": i,
            "leaf": leaf,
            "email": (employees[i].get("email") if i < len(employees) else None),
            "position": (employees[i].get("position") if i < len(employees) else None)
        })

    return jsonify({"success": True, "users": users})

#====================================================================================================
# Get list of leaves by role
@app.route('/get_leaves', methods=['POST'])
def get_leaves():
    try:
        data = request.get_json()
        role = data['role']
        
        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        if not os.path.exists(roots_path):
            return jsonify({"success": False, "message": f"Role {role} does not exist!"})

        with open(roots_path, 'r', encoding='utf-8') as f:
            roots = json.load(f)

        leaves = roots.get('leaves', [])
        return jsonify({"success": True, "leaves": leaves})
    except Exception as e:
        return jsonify({"success": False, "message": f"Server error: {e}"})

# Delete leaves by indices
@app.route('/delete_leaves', methods=['POST'])
def delete_leaves():
    try:
        data = request.get_json()
        role = data['role']
        indices = data['indices']  # List of indices to delete
        
        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        if not os.path.exists(roots_path):
            return jsonify({"success": False, "message": f"Role {role} does not exist!"})

        with open(roots_path, 'r', encoding='utf-8') as f:
            roots = json.load(f)

        leaves = roots.get('leaves', [])
        emails = roots.get('emails', [])
        
        # Check valid indices
        for idx in indices:
            if not (0 <= idx < len(leaves)):
                return jsonify({"success": False, "message": f"Index {idx} is invalid!"})
            if leaves[idx] == '0':
                return jsonify({"success": False, "message": f"Index {idx} is already empty!"})

        # Read employees file to delete corresponding email and secret
        employees_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../employees/employees_{role}.json"))
        employees = []
        if os.path.exists(employees_path):
            with open(employees_path, 'r', encoding='utf-8') as f:
                employees = json.load(f)

        # Sort indices in descending order to delete from end to beginning
        sorted_indices = sorted(indices, reverse=True)
        
        # Delete leaves, emails and employees by indices
        for idx in sorted_indices:
            # Delete leaf
            leaves[idx] = '0'
            # Delete corresponding email directly from array
            if idx < len(emails):
                emails.pop(idx)
            # Delete corresponding employee from employees file
            if idx < len(employees):
                employees.pop(idx)

        # Move non-zero leaves to the front
        non_zero_leaves = [leaf for leaf in leaves if leaf != '0']
        zero_count = len(leaves) - len(non_zero_leaves)
        leaves = non_zero_leaves + ['0'] * zero_count

        # Emails only contain actual emails, not '0'
        # No need to add '0' to emails

        # Update root
        roots['leaves'] = leaves
        roots['emails'] = emails
        roots['root'] = build_merkle_root(leaves)

        # Save roots file
        with open(roots_path, 'w', encoding='utf-8') as f:
            json.dump(roots, f, ensure_ascii=False, indent=2)

        # Save updated employees file
        if os.path.exists(employees_path):
            with open(employees_path, 'w', encoding='utf-8') as f:
                json.dump(employees, f, ensure_ascii=False, indent=2)

        return jsonify({"success": True, "message": f"Successfully deleted {len(indices)} leaves and corresponding employees!"})
    except Exception as e:
        import traceback
        print(traceback.format_exc())
        return jsonify({"success": False, "message": f"Server error: {e}"})

#====================================================================================================

#========================================= Redirect and JSON file functions =========================================

# Redirect dashboard by role - kiểm tra session và role
@app.route("/home/<path:filename>")
def serve_home(filename):

    if filename == "add_user.html":
        home_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../home"))
        return send_from_directory(home_dir, filename)
    # Chỉ kiểm tra đã đăng nhập chưa
    if 'user_role' not in session:
        return redirect('/')
    
    # Lấy role từ filename (vd: "finance-dashboard.html" -> "finance")
    # Tách cả role và position từ filename
    if '-' in filename:
        parts = filename.split('-')
        requested_role = parts[0]
        requested_position = parts[1]
    else:
        requested_role = requested_position = None

    user_role = session.get('user_role')
    user_position = session.get('position')

    print(f"[DEBUG] Requested: role={requested_role}, position={requested_position}")
    print(f"[DEBUG] Session: role={user_role}, position={user_position}")

    # Nếu role hoặc position không đúng → redirect về đúng dashboard
    if requested_role != user_role or requested_position != user_position:
        return redirect(f"/home/{user_role}-{user_position}-dashboard.html")

    # Get path to home directory at same level as prover
    home_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../home"))
    return send_from_directory(home_dir, filename)


# Server the register page
@app.route('/register')
def serve_register():
    html_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../Register/register.html"))
    return send_file(html_path)

# Server the delete page
@app.route('/delete')
def serve_delete():
    html_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../Delete/Delete.html"))
    return send_file(html_path)

@app.route('/roots/<path:filename>')
def serve_myfile(filename):
    # Absolute or relative path to directory containing file
    file_path = f"../../roots/{filename}"
    return send_file(file_path)

@app.route('/outputs/merkle_proof_js/<filename>')
def serve_wasm(filename):
    wasm_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs/merkle_proof_js"))
    file_path = os.path.join(wasm_dir, filename)
    if not os.path.exists(file_path):
        abort(404)
    return send_file(file_path)

@app.route('/outputs/<filename>')
def serve_zkey(filename):
    outputs_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs"))
    file_path = os.path.join(outputs_dir, filename)
    if not os.path.exists(file_path):
        abort(404)
    return send_file(file_path)

#====================================================================================================

if __name__ == "__main__":
    app.run(debug=True, port=5001)