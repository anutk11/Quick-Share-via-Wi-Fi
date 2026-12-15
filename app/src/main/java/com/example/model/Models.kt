package com.example.model

data class DiscoveredDevice(
    val id: String,
    val name: String,
    val ipAddress: String,
    val port: Int = 5050,
    val lastSeenTimestamp: Long = System.currentTimeMillis(),
    val online: Boolean = true,
)

data class ChatMessage(
    val id: String,
    val senderId: String,
    val isFromMe: Boolean,
    val isFile: Boolean,
    val timestamp: Long,
    val textOrFileName: String,
    /** לקובץ שהתקבל: כתובת לפתיחה (content:// או file://) */
    val uri: String? = null,
    val failed: Boolean = false,
)

enum class TransferType { TEXT, FILE }

data class TransferHistoryItem(
    val id: String,
    val timestamp: Long,
    val type: TransferType,
    val targetName: String,
    val targetIp: String,
    val payloadInfo: String,
    val sizeBytes: Long,
    val isSuccess: Boolean,
    val errorMessage: String? = null,
    val incoming: Boolean = false,
)

data class HotspotInfo(
    val isActive: Boolean = false,
    val ssid: String = "",
    val password: String = "",
    val error: String? = null,
)

data class WebShareUpload(
    val id: String,
    val filename: String,
    val uri: String,
    val timestamp: Long,
)

/** שאלה "לקבל את הקובץ?" ממכשיר לא מוכר. */
data class ReceiveQuestion(
    val id: String,
    val senderName: String,
    val ip: String,
    val fileName: String,
    val size: Long,
    val folder: Boolean,
)
