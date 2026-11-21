package com.example.model

data class DiscoveredDevice(
    val id: String,
    val name: String,
    val ipAddress: String,
    val port: Int = 5050,
    val lastSeenTimestamp: Long = System.currentTimeMillis(),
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

enum class TransferState { IDLE, CONNECTING, SENDING, SUCCESS, FAILED }

enum class TransferType { TEXT, FILE }

data class TransferProgress(
    val state: TransferState = TransferState.IDLE,
    val type: TransferType = TransferType.TEXT,
    val targetName: String = "",
    val targetIp: String = "",
    val filenameOrTitle: String = "",
    val bytesTransferred: Long = 0L,
    val totalBytes: Long = 0L,
    val speedBytesPerSec: Long = 0L,
    val errorMessage: String? = null,
)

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
    val file: java.io.File,
    val timestamp: Long,
)

/** קבלה בתהליך: שם, בתים שהתקבלו, סה"כ */
data class ReceiveProgress(val name: String, val done: Long, val total: Long)
