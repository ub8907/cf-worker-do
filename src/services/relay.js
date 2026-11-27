let inMemoryRelayIP = null;

export async function loadRelayIPFromState(state) {
  if (!state?.storage) return inMemoryRelayIP;
  try {
    return (await state.storage.get('relayIP')) ?? null;
  } catch {
    return inMemoryRelayIP;
  }
}

export async function saveRelayIPToState(state, nextRelayIP) {
  const clean = String(nextRelayIP || '').trim() || null;
  inMemoryRelayIP = clean;
  if (state?.storage) {
    if (clean) {
      await state.storage.put('relayIP', clean);
    } else {
      await state.storage.delete('relayIP');
    }
  }
  return clean;
}
