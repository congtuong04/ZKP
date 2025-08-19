// /static/js/changePass.js
document.addEventListener('DOMContentLoaded', function () {
  const form = document.getElementById('changePassForm');
  if (!form) return;

  form.addEventListener('submit', async function (e) {
    e.preventDefault();

    const submitBtn = this.querySelector('button[type="submit"]');
    const originalHTML = submitBtn.innerHTML;
    submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Đang xử lý...';
    submitBtn.disabled = true;

    try {
      // 1. Lấy email + role
      const email = (localStorage.getItem('zk_email') || '').trim().toLowerCase();
      if (!email) { alert('Không tìm thấy email đăng nhập!'); return; }
      const role = extractRoleFromEmail(email);

      // 2. Lấy mật khẩu
      const oldSecret = this.querySelector('input[name="old_secret"]').value.trim();
      const newSecret = this.querySelector('input[name="new_secret"]').value.trim();
      const confirm   = this.querySelector('input[name="confirm_secret"]').value.trim();

      if (newSecret !== confirm) { alert('Mật khẩu mới và xác nhận không khớp!'); return; }
      if (newSecret === oldSecret) { alert('Mật khẩu mới không được giống mật khẩu cũ!'); return; }

      // 3. Generate proof
      let proof, publicSignals, index;
      ({ proof, publicSignals, index } = await generateProof(email, oldSecret, role));

      // 4. Verify old password (server lưu root vào session)
      const vres = await fetch('/verify_old_password', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ proof, publicSignals })
      });
      const vjson = await vres.json();
      if (!vjson.success) { alert(vjson.message || 'Mật khẩu cũ không đúng!'); return; }

      // 5. Hash leaf mới
      const newLeaf = await hashLeaf(email, newSecret);

      // 6. Change password (cập nhật employees + Merkle)
      const cres = await fetch('/change_password', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({
          new_leaf: newLeaf,
          index: index,
          role: role,      // fallback nếu server không có root trong session
          email: email,
          new_secret: newSecret
        })
      });
      const cjson = await cres.json();
      if (!cjson.success) { alert(cjson.message || 'Đổi mật khẩu thất bại!'); return; }

      alert('Đổi mật khẩu thành công! Vui lòng đăng nhập lại.');
      window.location.href = "/";
    } catch (err) {
      alert('Lỗi: ' + (err?.message || err));
    } finally {
      submitBtn.innerHTML = originalHTML;
      submitBtn.disabled = false;
    }
  });

  // Hiện/ẩn mật khẩu
  const showPassword = document.getElementById('showPassword');
  if (showPassword) {
    showPassword.addEventListener('change', function () {
      ['oldSecret','newSecret','confirmSecret'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.type = this.checked ? 'text' : 'password';
      });
    });
  }
});
