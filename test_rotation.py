from key_rotation import rotate_key, fingerprint, generate_salt

old_key = b"A" * 32

salt = generate_salt()

new_key = rotate_key(old_key, salt, 1)

print("Old key fingerprint:", fingerprint(old_key))
print("New key fingerprint:", fingerprint(new_key))

if old_key != new_key:
    print("SUCCESS: Key rotation worked!")
else:
    print("ERROR: Keys are the same!")