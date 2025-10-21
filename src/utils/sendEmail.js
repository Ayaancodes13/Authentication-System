import nodemailer from "nodemailer"

export const sendEmail = async function(to,html){
    try {
        const transporter = nodemailer.createTransport({
            service: "gmail",
            auth: {
                user: process.env.APP_GMAIL_ADDRESS,
                pass: process.env.APP_GMAIL_PASSWORD
            }
        })
        const mailOptions = {
            from: "My Auth App",
            to,
            subject: "Password Reset Link",
            html
        }

        const emailInfo = await transporter.sendMail(mailOptions)
        console.log("email sent to ", to)
        return emailInfo
    } catch (error) {
        console.error("Error sending Email to: ",to, "Error: ", error)
        throw new Error("Email could't be sent")
    }
}