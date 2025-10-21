export const  htmlGenerator = function(username,resetLink){

    return (
        `
  <div style="font-family: Arial, sans-serif; color: #333; line-height: 1.6;">
    <h2 style="color: #4A90E2;">Password Reset Request</h2>
    <p>Hello ${username || "User"},</p>
    <p>
      You recently requested to reset your password. Click the button below to set a new password:
    </p>
    <a href="${resetLink}" 
       style="display:inline-block;background:#4A90E2;color:#fff;
              padding:10px 20px;border-radius:5px;text-decoration:none;">
      Reset Password
    </a>
    <p style="margin-top:10px;">
      This link is valid for <strong>15 minutes</strong>. If you didn’t request this,
      please ignore this email.
    </p>
    <hr style="margin:20px 0;border:none;border-top:1px solid #eee;">
    <p style="font-size:12px;color:#777;">
      © ${new Date().getFullYear()} MyApp. All rights reserved.
    </p>
  </div>
  `
    )
}