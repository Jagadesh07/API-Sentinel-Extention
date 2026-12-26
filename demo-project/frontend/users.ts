export async function loadUsers() {
  const response = await fetch('/users');
  const user = await response.json();
  return user.email;
}

export async function getUserProfile(userId: string) {
  // Template literal consumer
  const response = await fetch(`/users/${userId}`);
  const details = await response.json();
  return details.name;
}

export async function checkLegacyRoute() {
  // Consumer for removed legacy route
  const response = await fetch('/legacy');
  return response.ok;
}
