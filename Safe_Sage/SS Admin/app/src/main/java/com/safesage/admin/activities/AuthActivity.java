package com.safesage.admin.activities;

import android.content.Intent;
import android.os.Bundle;
import android.text.method.HideReturnsTransformationMethod;
import android.text.method.PasswordTransformationMethod;
import android.util.Patterns;
import android.view.View;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import com.google.firebase.FirebaseNetworkException;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseAuthException;
import com.google.firebase.auth.FirebaseAuthInvalidCredentialsException;
import com.google.firebase.auth.FirebaseAuthInvalidUserException;
import com.google.firebase.auth.FirebaseAuthUserCollisionException;
import com.google.firebase.auth.FirebaseAuthWeakPasswordException;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.auth.UserProfileChangeRequest;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.SetOptions;
import com.safesage.admin.R;
import com.safesage.admin.base.BaseActivity;
import com.safesage.admin.ui.components.SkeuomorphicButton;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/** Login, registration and password recovery. */
public class AuthActivity extends BaseActivity {
    private boolean registerMode = false;
    private TextView chipLogin, chipRegister;
    private EditText etName, etEmail, etPassword, etConfirm;
    private SkeuomorphicButton btnSubmit;
    private ProgressBar progress;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_auth);
        chipLogin = findViewById(R.id.chipLogin);
        chipRegister = findViewById(R.id.chipRegister);
        etName = findViewById(R.id.etName);
        etEmail = findViewById(R.id.etEmail);
        etPassword = findViewById(R.id.etPassword);
        etConfirm = findViewById(R.id.etConfirm);
        btnSubmit = findViewById(R.id.btnSubmit);
        progress = findViewById(R.id.progress);

        chipLogin.setOnClickListener(v -> setMode(false));
        chipRegister.setOnClickListener(v -> setMode(true));
        btnSubmit.setOnClickListener(v -> submit());
        findViewById(R.id.tvForgot).setOnClickListener(v -> forgot());
        ((android.widget.CheckBox) findViewById(R.id.cbShow)).setOnCheckedChangeListener((b, on) -> {
            android.text.method.TransformationMethod tm = on
                    ? HideReturnsTransformationMethod.getInstance() : PasswordTransformationMethod.getInstance();
            etPassword.setTransformationMethod(tm);
            etConfirm.setTransformationMethod(tm);
            etPassword.setSelection(etPassword.getText().length());
        });
        setMode(false);
    }

    private void setMode(boolean register) {
        registerMode = register;
        chipLogin.setSelected(!register);
        chipRegister.setSelected(register);
        etName.setVisibility(register ? View.VISIBLE : View.GONE);
        etConfirm.setVisibility(register ? View.VISIBLE : View.GONE);
        btnSubmit.setText(register ? "Create account" : "Log in");
        findViewById(R.id.tvForgot).setVisibility(register ? View.GONE : View.VISIBLE);
    }

    private void busy(boolean b) {
        progress.setVisibility(b ? View.VISIBLE : View.GONE);
        btnSubmit.setEnabled(!b);
    }

    private void submit() {
        final String email = etEmail.getText().toString().trim().toLowerCase(Locale.ROOT);
        final String pass = etPassword.getText().toString();
        final String name = etName.getText().toString().trim();

        if (!Patterns.EMAIL_ADDRESS.matcher(email).matches()) { etEmail.setError("Enter a valid email"); return; }
        if (pass.length() < 6) { etPassword.setError("At least 6 characters"); return; }
        if (registerMode) {
            if (name.length() < 2) { etName.setError("Enter your name"); return; }
            if (!pass.equals(etConfirm.getText().toString())) { etConfirm.setError("Passwords do not match"); return; }
        }

        busy(true);
        FirebaseAuth auth = FirebaseAuth.getInstance();
        if (registerMode) {
            auth.createUserWithEmailAndPassword(email, pass).addOnCompleteListener(t -> {
                if (!t.isSuccessful()) { busy(false); toast(friendly(t.getException())); return; }
                FirebaseUser u = auth.getCurrentUser();
                if (u == null) { busy(false); toast("Please log in"); return; }
                u.updateProfile(new UserProfileChangeRequest.Builder().setDisplayName(name).build());
                u.sendEmailVerification();
                Map<String, Object> m = new HashMap<>();
                m.put("email", email);
                m.put("displayName", name);
                m.put("createdAt", FieldValue.serverTimestamp());
                m.put("lastSeen", FieldValue.serverTimestamp());
                FirebaseFirestore.getInstance().collection("users").document(u.getUid())
                        .set(m, SetOptions.merge())
                        .addOnCompleteListener(x -> goMain());
            });
        } else {
            auth.signInWithEmailAndPassword(email, pass).addOnCompleteListener(t -> {
                if (t.isSuccessful()) goMain();
                else { busy(false); toast(friendly(t.getException())); }
            });
        }
    }

    private void forgot() {
        String email = etEmail.getText().toString().trim().toLowerCase(Locale.ROOT);
        if (!Patterns.EMAIL_ADDRESS.matcher(email).matches()) { etEmail.setError("Enter your email first"); return; }
        busy(true);
        FirebaseAuth.getInstance().sendPasswordResetEmail(email).addOnCompleteListener(t -> {
            busy(false);
            toast(t.isSuccessful() ? "If this email has an account, a reset link was sent"
                    : friendly(t.getException()));
        });
    }

    private void goMain() {
        Intent i = new Intent(this, MainActivity.class);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        startActivity(i);
        finish();
    }

    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }

    static String friendly(Exception e) {
        if (e instanceof FirebaseAuthWeakPasswordException) return "Password is too weak (min 6 characters)";
        if (e instanceof FirebaseAuthInvalidUserException) return "No account found for this email";
        if (e instanceof FirebaseAuthInvalidCredentialsException) return "Incorrect email or password";
        if (e instanceof FirebaseAuthUserCollisionException) return "An account with this email already exists";
        if (e instanceof FirebaseNetworkException) return "No internet connection";
        if (e instanceof FirebaseAuthException) {
            String code = ((FirebaseAuthException) e).getErrorCode();
            if ("ERROR_OPERATION_NOT_ALLOWED".equals(code))
                return "Email/Password sign-in is not enabled in Firebase console";
        }
        if (e != null && e.getMessage() != null && e.getMessage().contains("CONFIGURATION_NOT_FOUND"))
            return "Enable Email/Password sign-in in Firebase console (Authentication)";
        return "Something went wrong. Please try again";
    }
}
