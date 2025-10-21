import mongoose, {Schema} from "mongoose";

const sessionSchema = new Schema(
    {
        userId: {
            type: Schema.Types.ObjectId,
            ref: "User",
            index: true
        },
        refreshTokenHash: {
            type: String,
            index: true
        },
        revoked: {
            type: Boolean,
            default: false,
            index: true
        }
    }
)



sessionSchema.methods.revoke = async function(){
    this.revoked = true
    await this.save()
    return this
}

export const Session = mongoose.model("Session", sessionSchema)