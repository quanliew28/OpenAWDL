package org.openawdl.app

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException

/**
 * Storage Access Framework helpers.
 *
 * Sending: ACTION_OPEN_DOCUMENT, then the app copies the selected document
 * into its own send directory; the backend only ever receives the resulting
 * one-component file id. Receiving: ACTION_OPEN_DOCUMENT_TREE, then the app
 * copies each completed staging path into the tree the user chose. Received
 * files are never opened, only copied.
 */
object Saf {
    fun displayName(context: Context, uri: Uri): String? {
        if (uri.scheme == ContentResolver.SCHEME_CONTENT) {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (index >= 0) return cursor.getString(index)
                    }
                }
        }
        return uri.lastPathSegment?.substringAfterLast('/')
    }

    /**
     * Copies a content URI into [directory], returning the file and its
     * protocol-safe id. The id is one component: no separators, no leading
     * dot, at most 200 bytes.
     */
    fun copyToOwnDirectory(context: Context, uri: Uri, directory: File): Pair<File, String>? {
        val name = displayName(context, uri) ?: "file"
        val id = safeFileId(name)
        directory.mkdirs()
        val target = File(directory, id)
        val input = context.contentResolver.openInputStream(uri) ?: return null
        input.use { source ->
            target.outputStream().use { sink -> source.copyTo(sink) }
        }
        return target to id
    }

    /** Persists a tree grant so the save folder survives a restart. */
    fun persistTree(context: Context, uri: Uri): Boolean = try {
        context.contentResolver.takePersistableUriPermission(
            uri,
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
        )
        true
    } catch (_: SecurityException) {
        false
    }

    /**
     * Copies a staging file or directory into the chosen tree, creating
     * subdirectories as needed. Returns the top-level destination name.
     */
    fun copyToTree(context: Context, treeUri: Uri, source: File): String {
        val tree = DocumentsContract.getTreeDocumentId(treeUri)
        val parent = DocumentsContract.buildDocumentUriUsingTree(treeUri, tree)
        return copyInto(context, treeUri, parent, source)
    }

    private fun copyInto(context: Context, treeUri: Uri, parent: Uri, source: File): String {
        val resolver = context.contentResolver
        val mime = if (source.isDirectory) {
            DocumentsContract.Document.MIME_TYPE_DIR
        } else {
            mimeOf(source.name)
        }
        val target = createUnique(resolver, parent, source.name, mime)
            ?: throw FileNotFoundException("cannot create ${source.name} in the chosen folder")
        val name = DocumentsContract.getDocumentId(target).substringAfterLast('/')
        if (source.isDirectory) {
            source.listFiles()?.sortedBy { it.name }?.forEach { child ->
                copyInto(context, treeUri, target, child)
            }
        } else {
            val output = resolver.openOutputStream(target)
                ?: throw FileNotFoundException("cannot open ${source.name} for writing")
            FileInputStream(source).use { input ->
                output.use { sink -> input.copyTo(sink) }
            }
        }
        return name
    }

    private fun createUnique(
        resolver: ContentResolver,
        parent: Uri,
        name: String,
        mime: String,
    ): Uri? {
        val dot = name.lastIndexOf('.')
        val stem = if (dot > 0) name.substring(0, dot) else name
        val suffix = if (dot > 0) name.substring(dot) else ""
        val candidates = sequence {
            yield(name)
            for (n in 1..99) yield("$stem ($n)$suffix")
            yield("$stem-${System.currentTimeMillis()}$suffix")
        }
        for (candidate in candidates) {
            val uri = try {
                DocumentsContract.createDocument(resolver, parent, mime, candidate)
            } catch (_: Exception) {
                null
            }
            if (uri != null) return uri
        }
        return null
    }

    private fun mimeOf(name: String): String {
        val extension = name.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
            ?: "application/octet-stream"
    }

    /** One safe path component, matching the backend's file-id rules. */
    fun safeFileId(name: String): String {
        val base = name.substringAfterLast('/').substringAfterLast('\\')
        val cleaned = buildString {
            base.forEach { c -> append(if (c.isISOControl()) '_' else c) }
        }.trim().trimStart('.')
        val safe = cleaned.ifEmpty { "file" }.take(200)
        return if (safe.isEmpty()) "file" else safe
    }
}
