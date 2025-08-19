document.addEventListener('DOMContentLoaded', function () {
  const changePassForm = document.getElementById('changePassForm');
  if (changePassForm) {
    changePassForm.addEventListener('submit', async function (e) {
      e.preventDefault();

      const submitBtn = this.querySelector('button[type="submit"]');
      const originalHTML = submitBtn.innerHTML;
      submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin it-icon"></i> Đang xác nhận...';
      submitBtn.disabled = true;

      try {
        const email = localStorage.getItem('zk_email');
        if (!email) {
          alert('Login email not found!');
          return;
        }
        const role = extractRoleFromEmail(email);

        const oldSecret = this.querySelector('input[name="old_secret"]').value.trim();
        const newSecret = this.querySelector('input[name="new_secret"]').value.trim();
        const confirmSecret = this.querySelector('input[name="confirm_secret"]').value.trim();

        if (!oldSecret || !newSecret || !confirmSecret) {
          alert('Please fill in all fields!');
          return;
        }
        if (newSecret !== confirmSecret) {
          alert('New password and confirmation do not match!');
          return;
        }
        if (newSecret === oldSecret) {
          alert('New password cannot be the same as current password!');
          return;
        }

        // 1. Generate proof
        let proof, publicSignals, index;
        try {
          ({ proof, publicSignals, index } = await generateProof(email, oldSecret, role));
        } catch (err) {
          console.error("❌ Error generating proof:", err);
          alert('Error generating proof: ' + err);
          return;
        }

        // 2. Verify old password
        let verifyJson;
        try {
          const verifyRes = await fetch('/verify_old_password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ proof, publicSignals })
          });
          verifyJson = await verifyRes.json();
          console.log("✅ verify_old_password response:", verifyJson);
        } catch (err) {
          console.error("❌ Error verifying old password:", err);
          alert('Old password verification error: ' + err);
          return;
        }
        if (!verifyJson.success) {
          alert('Old password verification failed!');
          return;
        }

        // 3. Hash new leaf
        let newLeaf;
        try {
          newLeaf = await hashLeaf(email, newSecret);
          console.log("✅ newLeaf generated:", newLeaf);
        } catch (err) {
          console.error("❌ Error hashing new password:", err);
          alert('Error hashing new password: ' + err);
          return;
        }

        // 4. Send change_password request
        const payload = {
          email: email,
          role: role,
          new_secret: newSecret,
          index: index,
          new_leaf: newLeaf
        };

        console.log("📤 Sending payload to /change_password:", payload);

        try {
          const changeRes = await fetch('/change_password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          });

          // Nếu server không trả JSON hợp lệ → in raw text
          let changeText = await changeRes.text();
          console.log("📥 Raw response from /change_password:", changeText);

          let changeJson;
          try {
            changeJson = JSON.parse(changeText);
          } catch (e) {
            console.error("❌ Failed to parse JSON:", e);
            alert("Server did not return valid JSON. Status " + changeRes.status);
            return;
          }

          if (changeJson.success) {
            alert('Password changed successfully! Please login again.');
            window.location.href = "/";
          } else {
            alert('❌ Change password failed: ' + (changeJson.message || 'Unknown error'));
          }
        } catch (err) {
          console.error("❌ Error calling /change_password:", err);
          alert('Server error: ' + err);
        }

      } catch (error) {
        console.error("❌ Unexpected error:", error);
        alert('Unexpected error: ' + error);
      } finally {
        submitBtn.innerHTML = originalHTML;
        submitBtn.disabled = false;
      }
    });
  }

  // Toggle password visibility
  const showPassword = document.getElementById('showPassword');
  if (showPassword) {
    showPassword.addEventListener('change', function () {
      ['oldSecret', 'newSecret', 'confirmSecret'].forEach(id => {
        const field = document.getElementById(id);
        if (field) field.type = this.checked ? 'text' : 'password';
      });
    });
  }
});
