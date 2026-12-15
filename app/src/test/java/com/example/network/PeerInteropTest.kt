package com.example.network

import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized

@RunWith(Parameterized::class)
class PeerInteropTest(@Suppress("unused") private val name: String, private val scenario: (Interop) -> Unit) {
    @Test(timeout = 90_000)
    fun run() = Interop().use { scenario(it) }

    companion object {
        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun data(): List<Array<Any>> = Interop.scenarios.map { arrayOf(it.first, it.second) }
    }
}
