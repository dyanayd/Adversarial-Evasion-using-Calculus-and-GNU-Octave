% Multivariable Calculus: MAT1011 Project
% Topic: Adversarial Evasion on Security Classifier Surfaces
clc; clear; close all;

pkg load symbolic;

disp('Adversarial Evasion and Loss Surface Analyzer');
disp('Feature x: Normalized File Entropy');
disp('Feature y: Normalized API Call Rate');
disp(' ');

% 1. Enforced User Inputs
func_str = '';
while isempty(strtrim(func_str))
    func_str = input('Enter Loss Function f(x, y) [e.g. (x^2 - 1)^2 + y^2 + 0.3*x]: ', 's');
    if isempty(strtrim(func_str))
        disp('Input cannot be empty. Please enter a valid function.');
    end
end

p_start = [];
while length(p_start) ~= 2
    p_start = input('Enter Initial Malware State as [x0, y0] [e.g. [0.2, 0.3]]: ');
    if length(p_start) ~= 2
        disp('Invalid input. Please enter a 2-element vector like [0.2, 0.3].');
    end
end

x_min = -2; x_max = 2;
y_min = -2; y_max = 2;

% 2. Analytical Symbolic Calculus (Exact Expressions)
syms x y real;
clean_str = strrep(func_str, '.', '');
f_sym = sym(clean_str);

fx_sym  = diff(f_sym, x);
fy_sym  = diff(f_sym, y);
fxx_sym = diff(fx_sym, x);
fyy_sym = diff(fy_sym, y);
fxy_sym = diff(fx_sym, y);
D_sym   = fxx_sym * fyy_sym - (fxy_sym)^2;

disp(' ');
disp('Analytical Partial Derivatives:');
disp(['df/dx = ', char(fx_sym)]);
disp(['df/dy = ', char(fy_sym)]);
disp(['f_xx  = ', char(fxx_sym)]);
disp(['f_yy  = ', char(fyy_sym)]);
disp(['f_xy  = ', char(fxy_sym)]);
disp(['D     = ', char(D_sym)]);

% 3. Numerical Grid Setup
N = 100;
x_vec = linspace(x_min, x_max, N);
y_vec = linspace(y_min, y_max, N);
[X, Y] = meshgrid(x_vec, y_vec);

% Format expression with element-wise dots (.^, .*, ./) for grid evaluation
vec_str = clean_str;
vec_str = strrep(vec_str, '^', '.^');
vec_str = strrep(vec_str, '*', '.*');
vec_str = strrep(vec_str, '/', './');
vec_str = strrep(vec_str, '..', '.');

f_eval = @(x, y) eval(vec_str);
Z = f_eval(X, Y);

dx = x_vec(2) - x_vec(1);
dy = y_vec(2) - y_vec(1);
[dZ_dx, dZ_dy] = gradient(Z, dx, dy);

% 4. Gradient Ascent Trajectory (Attacker moving along steepest slope)
num_steps = 30;
step_size = 0.08;

path_x = zeros(1, num_steps);
path_y = zeros(1, num_steps);
path_x(1) = p_start(1);
path_y(1) = p_start(2);

for k = 1:num_steps-1
    cx = path_x(k);
    cy = path_y(k);

    % Interpolate the numerical gradient directly from the field
    gx = interp2(X, Y, dZ_dx, cx, cy, 'linear');
    gy = interp2(X, Y, dZ_dy, cx, cy, 'linear');
    g_norm = sqrt(gx^2 + gy^2);

    % Stop if reached boundary or critical plateau
    if isnan(g_norm) || g_norm < 1e-4
        path_x(k+1:end) = cx;
        path_y(k+1:end) = cy;
        break;
    end

    % Step along unit gradient vector
    nx = cx + step_size * (gx / g_norm);
    ny = cy + step_size * (gy / g_norm);

    % Keep inside domain bounds
    path_x(k+1) = max(min(nx, x_max), x_min);
    path_y(k+1) = max(min(ny, y_max), y_min);

    % Stop if clamped to edge
    if path_x(k+1) == cx && path_y(k+1) == cy
        path_x(k+1:end) = cx;
        path_y(k+1:end) = cy;
        break;
    end
end

path_z = f_eval(path_x, path_y);

% 5. Second Derivative Test at Terminal Point
x_end = path_x(end);
y_end = path_y(end);

[d2Z_dx2, ~]  = gradient(dZ_dx, dx, dy);
[~, d2Z_dy2]  = gradient(dZ_dy, dx, dy);
[d2Z_dxdy, ~] = gradient(dZ_dy, dx, dy);

fxx_val = interp2(X, Y, d2Z_dx2, x_end, y_end, 'linear');
fyy_val = interp2(X, Y, d2Z_dy2, x_end, y_end, 'linear');
fxy_val = interp2(X, Y, d2Z_dxdy, x_end, y_end, 'linear');
D_val   = fxx_val * fyy_val - (fxy_val^2);

disp(' ');
disp('Adversarial Evasion Results:');
disp(['Start Point (Detected Malware): (', num2str(p_start(1)), ', ', num2str(p_start(2)), ')']);
disp(['Terminal Point (Evaded State) : (', num2str(x_end), ', ', num2str(y_end), ')']);
disp(' ');
disp('Second Derivative Test at Terminal Point:');
disp(['f_xx value: ', num2str(fxx_val)]);
disp(['f_yy value: ', num2str(fyy_val)]);
disp(['Hessian Determinant D: ', num2str(D_val)]);

if D_val > 0 && fxx_val > 0
    classification = 'Local Minimum (Stable Classifier Basin)';
elseif D_val > 0 && fxx_val < 0
    classification = 'Local Maximum (Peak Loss / Complete Evasion)';
elseif D_val < 0
    classification = 'Saddle Point (Unstable Decision Boundary Ridge)';
else
    classification = 'Inconclusive Test / Flat Region';
end
disp(['Point Classification: ', classification]);

% 6. Visualization
figure('Name', 'Adversarial Evasion Trajectory', 'NumberTitle', 'off');

z_lift = 0.05 * (max(Z(:)) - min(Z(:)));
if z_lift == 0; z_lift = 0.2; end

% Subplot 1: 3D Surface
subplot(1, 2, 1);
surf(X, Y, Z, 'EdgeColor', 'none');
shading interp;
colormap('jet');
hold on;

plot3(path_x, path_y, path_z + z_lift, 'r-o', 'LineWidth', 2.5, 'MarkerSize', 5, 'MarkerFaceColor', 'r');
plot3(path_x(1), path_y(1), path_z(1) + z_lift, 'gs', 'MarkerSize', 10, 'MarkerFaceColor', 'g');
plot3(x_end, y_end, path_z(end) + z_lift, 'mp', 'MarkerSize', 12, 'MarkerFaceColor', 'm');

xlabel('Feature x (Entropy)');
ylabel('Feature y (API Calls)');
zlabel('Classifier Loss f(x, y)');
title('3D Loss Surface and Attack Path');
grid on;
view(-45, 40);

% Subplot 2: 2D Level Curves & Vector Field
subplot(1, 2, 2);
contour(X, Y, Z, 20);
hold on;

s = 5;
quiver(X(1:s:end, 1:s:end), Y(1:s:end, 1:s:end), ...
       dZ_dx(1:s:end, 1:s:end), dZ_dy(1:s:end, 1:s:end), 1.2, 'k');

plot(path_x, path_y, 'r-o', 'LineWidth', 2.5, 'MarkerFaceColor', 'r', 'MarkerSize', 5);
plot(path_x(1), path_y(1), 'gs', 'MarkerSize', 10, 'MarkerFaceColor', 'g');
plot(x_end, y_end, 'mp', 'MarkerSize', 12, 'MarkerFaceColor', 'm');

xlabel('Feature x (Entropy)');
ylabel('Feature y (API Calls)');
title('Level Curves and Gradient Field (\nabla f)');
legend('Level Curves (f=c)', '\nabla f Vectors', 'Attack Path', 'Start', 'End', 'Location', 'northeast');
axis tight;
grid on;
hold off;
