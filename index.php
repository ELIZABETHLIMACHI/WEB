<?php
session_start();

// Configuración de la base de datos
define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'secion');

// Conexión a la base de datos
$conexion = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conexion->connect_error) {
    die("Error de conexión: " . $conexion->connect_error);
}

// Establecer charset
$conexion->set_charset("utf8");

// Procesar formularios
$error = '';
$mensaje = '';

// Procesar login

if (isset($_POST['login'])) {
    $nick = trim($_POST['nick']);
    $password = trim($_POST['password']);
    
    if (!empty($nick) && !empty($password)) {
        $stmt = $conexion->prepare("SELECT * FROM usuarios WHERE Nick = ?");
        $stmt->bind_param("s", $nick);
        $stmt->execute();
        $result = $stmt->get_result();
        
        if ($result->num_rows === 1) {
            $usuario = $result->fetch_assoc();
            
            if ($password === $usuario['Clave']) { // En un sistema real, usaríamos password_verify con contraseñas hasheadas
                $_SESSION['usuario_id'] = $usuario['id'];
                $_SESSION['usuario_nick'] = $usuario['Nick'];
                $_SESSION['usuario_rol'] = $usuario['Rol'];
                $_SESSION['usuario_nombre'] = $usuario['Nombres'];
                
                header("Location: sistema_completo.php");
                exit();
            } else {
                $error = "Contraseña incorrecta";
            }
        } else {
            $error = "Usuario no encontrado";
        }
        $stmt->close();
    } else {
        $error = "Por favor, complete todos los campos";
    }
}

// Procesar registro
if (isset($_POST['registro'])) {
    $nombres = trim($_POST['nombres']);
    $ap_paterno = trim($_POST['ap_paterno']);
    $ap_materno = trim($_POST['ap_materno']);
    $nick = trim($_POST['nick']);
    $password = trim($_POST['password']);
    $confirm_password = trim($_POST['confirm_password']);
    $rol = trim($_POST['rol']);
    $correo = trim($_POST['correo']);
    $telefono = trim($_POST['telefono']);
    $direccion = trim($_POST['direccion']);
    
    // Validaciones
    if (empty($nombres) || empty($ap_paterno) || empty($nick) || empty($password) || empty($confirm_password) || empty($rol)) {
        $error = "Todos los campos obligatorios deben ser completados";
    } elseif ($password !== $confirm_password) {
        $error = "Las contraseñas no coinciden";
    } elseif (strlen($password) < 6) {
        $error = "La contraseña debe tener al menos 6 caracteres";
    } else {
        // Verificar si el nick ya existe
        $stmt = $conexion->prepare("SELECT id FROM usuarios WHERE Nick = ?");
        $stmt->bind_param("s", $nick);
        $stmt->execute();
        $result = $stmt->get_result();
        
        if ($result->num_rows > 0) {
            $error = "El nick de usuario ya existe. Por favor, elija otro.";
        } else {
            // Insertar nuevo usuario
            $stmt = $conexion->prepare("INSERT INTO usuarios (Nombres, Ap_paterno, Ap_materno, Nick, Clave, Rol, Correo, Telefono, Direccion) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
            $stmt->bind_param("sssssssss", $nombres, $ap_paterno, $ap_materno, $nick, $password, $rol, $correo, $telefono, $direccion);
            
            if ($stmt->execute()) {
                $mensaje = "Usuario registrado correctamente. Ahora puede iniciar sesión.";
            } else {
                $error = "Error al registrar usuario: " . $conexion->error;
            }
        }
        $stmt->close();
    }
}

// Procesar cambio de contraseña
if (isset($_POST['cambiar_password'])) {
    $password_actual = trim($_POST['password_actual']);
    $nueva_password = trim($_POST['nueva_password']);
    $confirmar_password = trim($_POST['confirmar_password']);
    
    if (empty($password_actual) || empty($nueva_password) || empty($confirmar_password)) {
        $error = "Todos los campos son obligatorios";
    } elseif ($nueva_password !== $confirmar_password) {
        $error = "Las nuevas contraseñas no coinciden";
    } elseif (strlen($nueva_password) < 6) {
        $error = "La nueva contraseña debe tener al menos 6 caracteres";
    } else {
        // Verificar contraseña actual
        $stmt = $conexion->prepare("SELECT Clave FROM usuarios WHERE id = ?");
        $stmt->bind_param("i", $_SESSION['usuario_id']);
        $stmt->execute();
        $result = $stmt->get_result();
        $usuario = $result->fetch_assoc();
        
        if ($password_actual === $usuario['Clave']) { // En un sistema real, usaríamos password_verify
            // Actualizar contraseña
            $stmt = $conexion->prepare("UPDATE usuarios SET Clave = ? WHERE id = ?");
            $stmt->bind_param("si", $nueva_password, $_SESSION['usuario_id']);
            
            if ($stmt->execute()) {
                $mensaje = "Contraseña actualizada correctamente";
            } else {
                $error = "Error al actualizar la contraseña";
            }
        } else {
            $error = "La contraseña actual es incorrecta";
        }
        $stmt->close();
    }
}

// Procesar eliminación de usuario
if (isset($_GET['eliminar'])) {
    if ($_SESSION['usuario_rol'] === 'administrador') {
        $id_eliminar = intval($_GET['eliminar']);
        
        if ($id_eliminar != $_SESSION['usuario_id']) {
            $stmt = $conexion->prepare("DELETE FROM usuarios WHERE id = ?");
            $stmt->bind_param("i", $id_eliminar);
            
            if ($stmt->execute()) {
                $mensaje = "Usuario eliminado correctamente";
            } else {
                $error = "Error al eliminar usuario";
            }
            $stmt->close();
        } else {
            $error = "No puede eliminarse a sí mismo";
        }
    } else {
        $error = "No tiene permisos para realizar esta acción";
    }
}

// Procesar modificación de usuario
if (isset($_POST['modificar_usuario'])) {
    if ($_SESSION['usuario_rol'] === 'administrador') {
        $id = intval($_POST['id']);
        $nombres = trim($_POST['nombres']);
        $ap_paterno = trim($_POST['ap_paterno']);
        $ap_materno = trim($_POST['ap_materno']);
        $nick = trim($_POST['nick']);
        $rol = trim($_POST['rol']);
        $correo = trim($_POST['correo']);
        $telefono = trim($_POST['telefono']);
        $direccion = trim($_POST['direccion']);
        
        // Verificar si el nick ya existe (excluyendo el usuario actual)
        $stmt = $conexion->prepare("SELECT id FROM usuarios WHERE Nick = ? AND id != ?");
        $stmt->bind_param("si", $nick, $id);
        $stmt->execute();
        $result = $stmt->get_result();
        
        if ($result->num_rows > 0) {
            $error = "El nick de usuario ya existe. Por favor, elija otro.";
        } else {
            $stmt = $conexion->prepare("UPDATE usuarios SET Nombres = ?, Ap_paterno = ?, Ap_materno = ?, Nick = ?, Rol = ?, Correo = ?, Telefono = ?, Direccion = ? WHERE id = ?");
            $stmt->bind_param("ssssssssi", $nombres, $ap_paterno, $ap_materno, $nick, $rol, $correo, $telefono, $direccion, $id);
            
            if ($stmt->execute()) {
                $mensaje = "Usuario modificado correctamente";
            } else {
                $error = "Error al modificar usuario: " . $conexion->error;
            }
        }
        $stmt->close();
    } else {
        $error = "No tiene permisos para realizar esta acción";
    }
}

// Cerrar sesión
if (isset($_GET['logout'])) {
    session_destroy();
    header("Location: sistema_completo.php");
    exit();
}

// Obtener datos según el rol del usuario
$usuarios = [];
if (isset($_SESSION['usuario_id'])) {
    $rol = $_SESSION['usuario_rol'];
    $id_usuario = $_SESSION['usuario_id'];
    
    switch ($rol) {
        case 'administrador':
            $query = "SELECT * FROM usuarios";
            break;
        case 'director':
            $query = "SELECT * FROM usuarios WHERE Rol IN ('profesor', 'estudiante')";
            break;
        case 'profesor':
            $query = "SELECT * FROM usuarios WHERE Rol = 'estudiante'";
            break;
        case 'estudiante':
            $query = "SELECT * FROM usuarios WHERE id = $id_usuario";
            break;
        default:
            $query = "SELECT * FROM usuarios WHERE id = $id_usuario";
            break;
    }
    
    $result = $conexion->query($query);
    if ($result) {
        $usuarios = $result->fetch_all(MYSQLI_ASSOC);
    }
}

// Obtener datos de usuario para modificación
$usuario_editar = null;
if (isset($_GET['editar'])) {
    if ($_SESSION['usuario_rol'] === 'administrador') {
        $id_editar = intval($_GET['editar']);
        $stmt = $conexion->prepare("SELECT * FROM usuarios WHERE id = ?");
        $stmt->bind_param("i", $id_editar);
        $stmt->execute();
        $result = $stmt->get_result();
        $usuario_editar = $result->fetch_assoc();
        $stmt->close();
    }
}
?>

<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sistema de Gestión de Usuarios</title>
      <div align="center">
<h1 style="font-size: 2.5em;">Sistema de Gestión de Usuarios</h1>
</div>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        }
        
        body {
            background: linear-gradient(135deg, #79ff0cff 0%, #c81feeff 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 20px;
        }
        
        .container {
            width: 100%;
            max-width: 1200px;
            background: white;
            border-radius: 10px;
            box-shadow: 0 15px 30px rgba(0, 0, 0, 0.2);
            overflow: hidden;
        }
        
        .header {
            background: #2c3e50;
            color: white;
            padding: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .header h1 {
            font-size: 24px;
        }
        
        .user-info {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        .btn {
            padding: 8px 16px;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-weight: 500;
            transition: all 0.3s;
        }
        
        .btn-primary {
            background: #f064a3ff;
            color: white;
        }
        
        .btn-primary:hover {
            background: #2980b9;
        }
        
        .btn-danger {
            background: #e74c3c;
            color: white;
        }
        
        .btn-danger:hover {
            background: #c0392b;
        }
        
        .btn-success {
            background: #2ecc71;
            color: white;
        }
        
        .btn-success:hover {
            background: #27ae60;
        }
        
        .btn-logout {
            background: #7f8c8d;
            color: white;
        }
        
        .btn-logout:hover {
            background: #636e72;
        }
        
        .content {
            padding: 20px;
        }
        
        .form-container {
            max-width: 600px;
            margin: 0 auto;
            padding: 20px;
            background: #f8f9fa;
            border-radius: 8px;
            margin-bottom: 20px;
        }
        
        .form-title {
            margin-bottom: 20px;
            color: #2c3e50;
            text-align: center;
        }
        
        .form-group {
            margin-bottom: 15px;
        }
        
        .form-group label {
            display: block;
            margin-bottom: 5px;
            font-weight: 500;
            color: #2c3e50;
        }
        
        .form-group input,
        .form-group select {
            width: 100%;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            font-size: 16px;
        }
        
        .form-group input:focus,
        .form-group select:focus {
            outline: none;
            border-color: #db348dff;
            box-shadow: 0 0 0 2px rgba(52, 152, 219, 0.2);
        }
        
        .message {
            padding: 10px;
            border-radius: 4px;
            margin-bottom: 15px;
            text-align: center;
        }
        
        .error {
            background: #ffdddd;
            color: #e74c3c;
            border: 1px solid #e74c3c;
        }
        
        .success {
            background: #ddffdd;
            color: #27ae60;
            border: 1px solid #27ae60;
        }
        
        .table-container {
            overflow-x: auto;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 20px;
        }
        
        th, td {
            padding: 12px 15px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        
        th {
            background-color: #f2f2f2;
            font-weight: 600;
            color: #2c3e50;
        }
        
        tr:hover {
            background-color: #f5f5f5;
        }
        
        .actions {
            display: flex;
            gap: 5px;
        }
        
        .login-register-container {
            display: flex;
            justify-content: center;
            gap: 20px;
            margin-top: 20px;
        }
        
        .login-form, .register-form {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 5px 15px rgba(0, 0, 0, 0.1);
            width: 100%;
            max-width: 400px;
        }
        
        .tab-container {
            display: flex;
            margin-bottom: 20px;
        }
        
        .tab {
            flex: 1;
            padding: 10px;
            text-align: center;
            background: #f8f9fa;
            cursor: pointer;
            border-bottom: 2px solid transparent;
        }
        
        .tab.active {
            border-bottom: 2px solid #3498db;
            font-weight: 600;
        }
        
        .tab-content {
            display: none;
        }
        
        .tab-content.active {
            display: block;
        }
        
        @media (max-width: 768px) {
            .login-register-container {
                flex-direction: column;
                align-items: center;
            }
            
            .header {
                flex-direction: column;
                gap: 10px;
                text-align: center;
            }
            
            .actions {
                flex-direction: column;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <?php if (isset($_SESSION['usuario_id'])): ?>
            <!-- Usuario autenticado -->
            <div class="header">
                <h1>Sistema de Gestión de Usuarios</h1>
                <div class="user-info">
                    <span>Bienvenido, <?php echo $_SESSION['usuario_nombre'] . " (" . $_SESSION['usuario_rol'] . ")"; ?></span>
                    <a href="?logout" class="btn btn-logout">Cerrar Sesión</a>
                </div>
            </div>
            
            <div class="content">
                <?php if (!empty($error)): ?>
                    <div class="message error"><?php echo $error; ?></div>
                <?php endif; ?>
                
                <?php if (!empty($mensaje)): ?>
                    <div class="message success"><?php echo $mensaje; ?></div>
                <?php endif; ?>
                
                <?php if ($_SESSION['usuario_rol'] === 'estudiante'): ?>
                    <!-- Formulario para cambiar contraseña (estudiantes) -->
                    <div class="form-container">
                        <h2 class="form-title">Cambiar Contraseña</h2>
                        <form method="POST">
                            <div class="form-group">
                                <label for="password_actual">Contraseña Actual</label>
                                <input type="password" id="password_actual" name="password_actual" required>
                            </div>
                            <div class="form-group">
                                <label for="nueva_password">Nueva Contraseña</label>
                                <input type="password" id="nueva_password" name="nueva_password" required minlength="6">
                            </div>
                            <div class="form-group">
                                <label for="confirmar_password">Confirmar Nueva Contraseña</label>
                                <input type="password" id="confirmar_password" name="confirmar_password" required minlength="6">
                            </div>
                            <button type="submit" name="cambiar_password" class="btn btn-primary">Cambiar Contraseña</button>
                        </form>
                    </div>
                <?php endif; ?>
                
                <?php if (isset($usuario_editar) && $_SESSION['usuario_rol'] === 'administrador'): ?>
                    <!-- Formulario para modificar usuario (administradores) -->
                    <div class="form-container">
                        <h2 class="form-title">Modificar Usuario</h2>
                        <form method="POST">
                            <input type="hidden" name="id" value="<?php echo $usuario_editar['id']; ?>">
                            <div class="form-group">
                                <label for="nombres">Nombres</label>
                                <input type="text" id="nombres" name="nombres" value="<?php echo $usuario_editar['Nombres']; ?>" required>
                            </div>
                            <div class="form-group">
                                <label for="ap_paterno">Apellido Paterno</label>
                                <input type="text" id="ap_paterno" name="ap_paterno" value="<?php echo $usuario_editar['Ap_paterno']; ?>" required>
                            </div>
                            <div class="form-group">
                                <label for="ap_materno">Apellido Materno</label>
                                <input type="text" id="ap_materno" name="ap_materno" value="<?php echo $usuario_editar['Ap_materno']; ?>">
                            </div>
                            <div class="form-group">
                                <label for="nick">Nick de Usuario</label>
                                <input type="text" id="nick" name="nick" value="<?php echo $usuario_editar['Nick']; ?>" required>
                            </div>
                            <div class="form-group">
                                <label for="rol">Rol</label>
                                <select id="rol" name="rol" required>
                                    <option value="administrador" <?php echo $usuario_editar['Rol'] === 'administrador' ? 'selected' : ''; ?>>Administrador</option>
                                    <option value="director" <?php echo $usuario_editar['Rol'] === 'director' ? 'selected' : ''; ?>>Director</option>
                                    <option value="profesor" <?php echo $usuario_editar['Rol'] === 'profesor' ? 'selected' : ''; ?>>Profesor</option>
                                    <option value="estudiante" <?php echo $usuario_editar['Rol'] === 'estudiante' ? 'selected' : ''; ?>>Estudiante</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label for="correo">Correo Electrónico</label>
                                <input type="email" id="correo" name="correo" value="<?php echo $usuario_editar['Correo']; ?>">
                            </div>
                            <div class="form-group">
                                <label for="telefono">Teléfono</label>
                                <input type="text" id="telefono" name="telefono" value="<?php echo $usuario_editar['Telefono']; ?>">
                            </div>
                            <div class="form-group">
                                <label for="direccion">Dirección</label>
                                <input type="text" id="direccion" name="direccion" value="<?php echo $usuario_editar['Direccion']; ?>">
                            </div>
                            <button type="submit" name="modificar_usuario" class="btn btn-success">Guardar Cambios</button>
                            <a href="sistema_completo.php" class="btn btn-logout">Cancelar</a>
                        </form>
                    </div>
                <?php endif; ?>
                
                <!-- Lista de usuarios según el rol -->
                <h2>Lista de Usuarios</h2>
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>ID</th>
                                <th>Nick</th>
                                <th>Rol</th>
                                <th>Nombres</th>
                                <th>Apellidos</th>
                                <th>Correo</th>
                                <th>Teléfono</th>
                                <?php if ($_SESSION['usuario_rol'] === 'administrador'): ?>
                                    <th>Acciones</th>
                                <?php endif; ?>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($usuarios as $usuario): ?>
                                <tr>
                                    <td><?php echo $usuario['id']; ?></td>
                                    <td><?php echo $usuario['Nick']; ?></td>
                                    <td><?php echo $usuario['Rol']; ?></td>
                                    <td><?php echo $usuario['Nombres']; ?></td>
                                    <td><?php echo $usuario['Ap_paterno'] . ' ' . $usuario['Ap_materno']; ?></td>
                                    <td><?php echo $usuario['Correo']; ?></td>
                                    <td><?php echo $usuario['Telefono']; ?></td>
                                    <?php if ($_SESSION['usuario_rol'] === 'administrador'): ?>
                                        <td class="actions">
                                            <a href="?editar=<?php echo $usuario['id']; ?>" class="btn btn-primary">Modificar</a>
                                            <a href="?eliminar=<?php echo $usuario['id']; ?>" class="btn btn-danger" onclick="return confirm('¿Está seguro de eliminar este usuario?')">Eliminar</a>
                                        </td>
                                    <?php endif; ?>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        <?php else: ?>
            <!-- Usuario no autenticado -->
            <div class="content">
                <h1 style="text-align: center; color: white; margin-bottom: 30px;">Sistema de Gestión de Usuarios</h1>
                
                <?php if (!empty($error)): ?>
                    <div class="message error"><?php echo $error; ?></div>
                <?php endif; ?>
                
                <?php if (!empty($mensaje)): ?>
                    <div class="message success"><?php echo $mensaje; ?></div>
                <?php endif; ?>
                
                <div class="login-register-container">
                    <div class="login-form">
                        <h2 class="form-title">Iniciar Sesión</h2>
                        <form method="POST">
                            <div class="form-group">
                                <label for="login_nick">Nick de Usuario</label>
                                <input type="text" id="login_nick" name="nick" required>
                            </div>
                            <div class="form-group">
                                <label for="login_password">Contraseña</label>
                                <input type="password" id="login_password" name="password" required>
                            </div>
                            <button type="submit" name="login" class="btn btn-primary" style="width: 100%;">Iniciar Sesión</button>
                        </form>
                    </div>
                    
                    <div class="register-form">
                        <h2 class="form-title">Registrarse</h2>
                        <form method="POST">
                            <div class="form-group">
                                <label for="nombres">Nombres *</label>
                                <input type="text" id="nombres" name="nombres" required>
                            </div>
                            <div class="form-group">
                                <label for="ap_paterno">Apellido Paterno *</label>
                                <input type="text" id="ap_paterno" name="ap_paterno" required>
                            </div>
                            <div class="form-group">
                                <label for="ap_materno">Apellido Materno</label>
                                <input type="text" id="ap_materno" name="ap_materno">
                            </div>
                            <div class="form-group">
                                <label for="reg_nick">Nick de Usuario *</label>
                                <input type="text" id="reg_nick" name="nick" required>
                            </div>
                            <div class="form-group">
                                <label for="reg_password">Contraseña *</label>
                                <input type="password" id="reg_password" name="password" required minlength="6">
                            </div>
                            <div class="form-group">
                                <label for="confirm_password">Confirmar Contraseña *</label>
                                <input type="password" id="confirm_password" name="confirm_password" required minlength="6">
                            </div>
                            <div class="form-group">
                                <label for="rol">Rol *</label>
                                <select id="rol" name="rol" required>
                                    <option value="">Seleccione un rol</option>
                                    <option value="administrador">Administrador</option>
                                    <option value="director">Director</option>
                                    <option value="profesor">Profesor</option>
                                    <option value="estudiante">Estudiante</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label for="correo">Correo Electrónico</label>
                                <input type="email" id="correo" name="correo">
                            </div>
                            <div class="form-group">
                                <label for="telefono">Teléfono</label>
                                <input type="text" id="telefono" name="telefono">
                            </div>
                            <div class="form-group">
                                <label for="direccion">Dirección</label>
                                <input type="text" id="direccion" name="direccion">
                            </div>
                            <button type="submit" name="registro" class="btn btn-success" style="width: 100%;">Registrarse</button>
                        </form>
                    </div>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <script>
        // Validación de formularios
        document.addEventListener('DOMContentLoaded', function() {
            const forms = document.querySelectorAll('form');
            
            forms.forEach(form => {
                form.addEventListener('submit', function(e) {
                    let valid = true;
                    const inputs = this.querySelectorAll('input[required]');
                    
                    inputs.forEach(input => {
                        if (!input.value.trim()) {
                            valid = false;
                            input.style.borderColor = 'red';
                        } else {
                            input.style.borderColor = '';
                        }
                    });
                    
                    // Validación específica para contraseñas
                    const password = this.querySelector('input[name="password"]');
                    const confirmPassword = this.querySelector('input[name="confirm_password"]');
                    
                    if (password && confirmPassword && password.value !== confirmPassword.value) {
                        valid = false;
                        confirmPassword.style.borderColor = 'red';
                        alert('Las contraseñas no coinciden');
                    }
                    
                    if (!valid) {
                        e.preventDefault();
                        alert('Por favor, complete todos los campos obligatorios');
                    }
                });
            });
        });
    </script>
</body>
</html>

<?php
$conexion->close();
?>