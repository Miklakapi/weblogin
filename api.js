let refreshing = null

// fetch that renews the access token when it has ended. A 401 means: log in again.
export async function request(path, options) {
    const response = await fetch(path, options)
    if (response.status !== 401) {
        return response
    }

    // A refresh token works once, so requests made together share one refresh.
    refreshing ??= fetch('api/refresh', { method: 'POST' }).finally(() => (refreshing = null))
    await refreshing

    // Tried even after a failed refresh: another tab may have just renewed the cookies.
    return fetch(path, options)
}

// call returns the answer of the API, and throws what it refused with.
export async function call(method, path, body) {
    const response = await request(`api/${path}`, { method, body: body && JSON.stringify(body) })
    if (!response.ok) {
        const reason = (await response.text()).trim()
        throw Object.assign(new Error(reason), { status: response.status })
    }

    return response.status === 204 ? null : response.json()
}
